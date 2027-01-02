use super::*;
use hex_state::{rflags::*, *};
use native::TARGET;
use std::{
    env,
    process::{Child, Command, Stdio},
};

struct Random(u64);
impl Random {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}
#[derive(Clone)]
struct Case {
    state: GuestState,
    mem: Scratch,
    // Only architecturally undefined flag bits may be ignored.
    undefined: u64,
    exit: ExitKind,
}
impl Case {
    fn new() -> Self {
        let mut state = GuestState {
            rip: IP,
            rflags: DEFAULT | ARITH_MASK,
            ..Default::default()
        };
        let mut random = Random(0xbadc0ffee);
        for r in &mut state.gpr {
            *r = random.next()
        }
        state.gpr[RSP] = DATA + 3584;
        state.gpr[RSI] = DATA + 512;
        state.gpr[RDI] = DATA + 1536;
        state.gpr[RCX] = 7;
        for v in &mut state.xmm {
            *v = [random.next(), random.next()]
        }
        let mut mem = [0; PAGE];
        for b in &mut mem {
            *b = random.next() as u8
        }
        Self {
            state,
            mem,
            undefined: 0,
            exit: ExitKind::Continue,
        }
    }
    fn flags(&self, undefined: u64) -> Self {
        Self {
            undefined,
            ..self.clone()
        }
    }
    fn exit(&self, exit: ExitKind) -> Self {
        Self {
            exit,
            ..self.clone()
        }
    }
}
struct Oracle {
    child: Child,
    tier: u8,
    words: u64,
    coverage: std::collections::BTreeSet<iced_x86::Mnemonic>,
    total: usize,
    failed: usize,
    contracts: usize,
}
impl Oracle {
    fn request(&mut self, c: &Case, bytes: &[u8]) -> (GuestState, Scratch) {
        for i in iced_x86::Decoder::new(64, bytes, iced_x86::DecoderOptions::NONE) {
            if i.mnemonic() != iced_x86::Mnemonic::Hlt {
                self.coverage.insert(i.mnemonic());
            }
        }
        let tx = self.child.stdin.as_mut().unwrap();
        tx.write_all(&(bytes.len() as u16).to_le_bytes()).unwrap();
        tx.write_all(&[self.tier]).unwrap();
        tx.write_all(bytes).unwrap();
        write_state(tx, &c.state, &c.mem).unwrap();
        let mut words = [0; 4];
        self.child
            .stdout
            .as_mut()
            .unwrap()
            .read_exact(&mut words)
            .unwrap_or_else(|e| panic!("worker error {e} for {bytes:02x?}"));
        self.words += u32::from_le_bytes(words) as u64;
        read_state(self.child.stdout.as_mut().unwrap())
            .unwrap_or_else(|e| panic!("worker error {e} for {bytes:02x?}"))
    }
    fn check(&mut self, c: &Case, bytes: &[u8]) {
        self.total += 1;
        if env::var_os("OMEN_TRACE").is_some() {
            eprintln!("#{} {bytes:02x?}", self.total)
        }
        let (mut want, mem) = if self.tier >= 2 && bytes == [0xd9, 0xd0] {
            // FNOP updates the saved x87 instruction pointer and opcode.
            native::capture(bytes, c.state.clone(), c.mem, true)
        } else {
            native::run(bytes, c.state.clone(), c.mem)
        };
        want.exit_kind = c.exit as u32;
        let (mut got, actual) = self.request(c, bytes);
        got.rflags &= !c.undefined;
        want.rflags &= !c.undefined;
        if got != want || mem != actual {
            self.failed += 1;
            if self.failed <= 20 {
                eprintln!(
                    "case {} {bytes:02x?}, native -> {}",
                    self.total,
                    TIERS[self.tier.min(2) as usize]
                );
                for k in 0..16 {
                    if want.gpr[k] != got.gpr[k] {
                        eprintln!("gpr{k}: {:016x} -> {:016x}", want.gpr[k], got.gpr[k])
                    }
                    if want.xmm[k] != got.xmm[k] {
                        eprintln!("xmm{k}: {:016x?} -> {:016x?}", want.xmm[k], got.xmm[k])
                    }
                    if want.ymm_hi[k] != got.ymm_hi[k] {
                        eprintln!("ymm_hi{k}: {:016x?} -> {:016x?}", want.ymm_hi[k], got.ymm_hi[k])
                    }
                }
                for (name, a, b) in [
                    ("rip", want.rip, got.rip),
                    ("flags", want.rflags, got.rflags),
                    ("mxcsr", want.mxcsr as u64, got.mxcsr as u64),
                    ("x87 cw", want.fpu_cw as u64, got.fpu_cw as u64),
                    ("exit", want.exit_kind as u64, got.exit_kind as u64),
                    ("aux", want.exit_aux, got.exit_aux),
                ] {
                    if a != b {
                        eprintln!("{name}: {a:x} -> {b:x}")
                    }
                }
                if let Some(k) = (0..PAGE).find(|&k| mem[k] != actual[k]) {
                    eprintln!("scratch+{k}: {:02x} -> {:02x}", mem[k], actual[k])
                }
            }
        }
    }
    fn contract(&mut self, c: &Case, bytes: &[u8], expected: GuestState) {
        let (s, mem) = self.request(c, bytes);
        assert_eq!(s, expected, "{bytes:02x?}");
        assert_eq!(mem, c.mem);
        self.contracts += 1
    }
}
const TIERS: [&str; 3] = ["SPELL", "CHARM", "RUNE v2"];
pub fn verify() -> io::Result<()> {
    let fp_widen_only = env::args().nth(1).as_deref() == Some("--fp-widen");
    let tiers = match env::args().nth(1).as_deref() {
        Some("--verify-all") => 0..=2,
        Some("--v2") | Some("--fp-widen") => 2..=2,
        Some("--charm") => 1..=1,
        _ => {
            eprintln!("Usage: hex-omen --verify-all | --charm | --v2 | --fp-widen");
            std::process::exit(2)
        }
    };
    let profile = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    let worker = env::current_exe()?
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("aarch64-unknown-linux-gnu")
        .join(profile)
        .join("hex-omen");
    let child = Command::new(env::var_os("QEMU_AARCH64").expect("source scripts/env.sh"))
        .arg("-L")
        .arg(env::var_os("ARM64_SYSROOT").unwrap())
        .arg(worker)
        .arg("--arm64-worker")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut sizes = [0; 3];
    let mut mismatches = 0;
    let mut oracle = Oracle {
        child,
        tier: 0,
        words: 0,
        coverage: Default::default(),
        total: 0,
        failed: 0,
        contracts: 0,
    };
    if fp_widen_only {
        oracle.tier = 11;
        fp_widen_differential(&mut oracle);
        println!(
            "Scalar-FP -> NEON loop widening (strict IEEE-754): {} cases, {} mismatches ({} words)",
            oracle.total, oracle.failed, oracle.words
        );
        drop(oracle.child.stdin.take());
        assert!(oracle.child.wait()?.success());
        if oracle.failed != 0 {
            std::process::exit(1);
        }
        return Ok(());
    }
    for tier in tiers {
        oracle.tier = tier;
        oracle.words = 0;
        oracle.total = 0;
        oracle.failed = 0;
        oracle.contracts = 0;
        oracle.coverage.clear();
        let name = TIERS[tier as usize];
        println!("Verifying {name}");
        traces(&mut oracle);
        deterministic(&mut oracle);
        let count = oracle.total;
        let failed = oracle.failed;
        println!("Deterministic: {}/{count} passed", count - failed);
        fuzz(&mut oracle);
        let total = oracle.total - count;
        println!(
            "Random multi-instruction: {}/{total} passed",
            total - (oracle.failed - failed)
        );
        contracts(&mut oracle);
        println!(
            "Additional ARM64 contract checks: {} passed",
            oracle.contracts
        );
        println!("Decoded mnemonics covered: {}", oracle.coverage.len());
        if env::var_os("OMEN_COVERAGE").is_some() {
            println!("{:?}", oracle.coverage)
        }
        println!(
            "Native vs {name}: {} cases, {} mismatches",
            oracle.total, oracle.failed
        );
        println!("{name} {} words", oracle.words);
        sizes[tier as usize] = oracle.words;
        if tier == 2 {
            let (n, f) = (oracle.total, oracle.failed);
            persistent(&mut oracle);
            println!(
                "Persistent boundaries: {} cases, {} mismatches",
                oracle.total - n,
                oracle.failed - f
            );
            let (n2, f2) = (oracle.total, oracle.failed);
            v2_isa_extensions(&mut oracle);
            fx_images(&mut oracle);
            adaptive_x87(&mut oracle);
            wide_division(&mut oracle);
            fploop_reductions(&mut oracle);
            {
                let saved_tier = oracle.tier;
                let (nw, fw) = (oracle.total, oracle.failed);
                oracle.tier = 11;
                fp_widen_differential(&mut oracle);
                oracle.tier = saved_tier;
                println!(
                    "Scalar-FP -> NEON loop widening (strict IEEE-754): {} cases, {} mismatches",
                    oracle.total - nw,
                    oracle.failed - fw
                );
            }
            println!(
                "RUNE v2 ISA extensions (BMI1/2, SSSE3, SSE4.1/4.2, AVX/AVX2/FMA3): {} cases, {} mismatches (total mnemonics: {})",
                oracle.total - n2,
                oracle.failed - f2,
                oracle.coverage.len()
            );
        }
        mismatches += oracle.failed;
        if tier == 2 {
            for mode in [9, 10] {
                oracle.tier = mode;
                oracle.total = 0;
                oracle.failed = 0;
                oracle.contracts = 0;
                oracle.words = 0;
                traces(&mut oracle);
                deterministic(&mut oracle);
                fuzz(&mut oracle);
                contracts(&mut oracle);
                fx_images(&mut oracle);
                adaptive_x87(&mut oracle);
                println!(
                    "v2 TRACE off, DEADFLAGS and IBC {}: {} cases, {} mismatches, {} contracts",
                    mode == 10,
                    oracle.total,
                    oracle.failed,
                    oracle.contracts
                );
                mismatches += oracle.failed;
            }
        }
    }
    drop(oracle.child.stdin.take());
    assert!(oracle.child.wait()?.success());
    if sizes[0] != 0 {
        println!(
            "Generated code including contracts: SPELL {} words vs CHARM {} words ({:.2}% reduction)",
            sizes[0],
            sizes[1],
            100.0 * (1.0 - sizes[1] as f64 / sizes[0] as f64)
        );
    }
    if mismatches != 0 {
        std::process::exit(1)
    }
    Ok(())
}
fn encoding(w: u32, byte: u8, wide: u8, modrm: u8) -> Vec<u8> {
    let mut b = Vec::new();
    if w == 16 {
        b.push(0x66)
    } else if w == 64 {
        b.push(0x48)
    }
    b.extend([if w == 8 { byte } else { wide }, modrm]);
    b
}
fn deterministic(o: &mut Oracle) {
    let c = Case::new();
    o.check(&c, &[0x90]);
    for w in [8, 16, 32, 64] {
        let mask = u64::MAX >> (64 - w);
        let sign = 1u64 << (w - 1);
        for (a, b) in [
            (0, 0),
            (0, 1),
            (15, 1),
            (sign - 1, 1),
            (sign, 1),
            (sign, sign),
            (mask, mask),
            (mask, 1),
            (sign + 1, mask),
        ] {
            for carry in [0, CF] {
                let mut t = c.clone();
                t.state.rflags = DEFAULT | carry | OF | AF;
                t.state.gpr[RAX] = a | (!mask & 0xaabbccdd11223344);
                t.state.gpr[RBX] = b;
                for op in [0, 8, 16, 24, 32, 40, 48, 56, 0x84] {
                    let undef = if matches!(op, 8 | 32 | 48 | 0x84) {
                        AF
                    } else {
                        0
                    };
                    o.check(&t.flags(undef), &encoding(w, op, op + 1, 0xd8));
                }
                for (op, modrm) in [
                    (0xfe, 0xc0),
                    (0xfe, 0xc8),
                    (0xf6, 0xd0),
                    (0xf6, 0xd8),
                    (0xf6, 0xe3),
                    (0xf6, 0xeb),
                ] {
                    o.check(
                        &t.flags(if modrm >= 0xe0 { SF | ZF | AF | PF } else { 0 }),
                        &encoding(w, op, op + 1, modrm),
                    )
                }
            }
        }
        for count in [0, 1, 2, 7, 8, 15, 16, 31, 32, 63, 64] {
            let mut t = c.clone();
            t.state.gpr[RCX] = count;
            let n = count as u32 & if w == 64 { 63 } else { 31 };
            for sub in [0, 1, 4, 5, 7] {
                let undef = if n == 0 {
                    0
                } else {
                    (if n > 1 { OF } else { 0 })
                        | (if sub >= 4 { AF } else { 0 })
                        | (if n >= w && matches!(sub, 4 | 5) {
                            CF
                        } else {
                            0
                        })
                };
                let case = t.flags(undef);
                o.check(&case, &encoding(w, 0xd2, 0xd3, 0xc0 + sub * 8));
                let mut code = encoding(w, 0xc0, 0xc1, 0xc0 + sub * 8);
                code.push(count as u8);
                o.check(&case, &code);
            }
            if w >= 16 && n <= w {
                for op in [0xa4, 0xac] {
                    let mut code = encoding(w, 0, 0x0f, op);
                    code.extend([0xd8, count as u8]);
                    o.check(
                        &t.flags(if n == 0 {
                            0
                        } else if n == 1 {
                            AF
                        } else {
                            AF | OF
                        }),
                        &code,
                    );
                }
            }
        }
        for signed in [false, true] {
            for (lo, hi, d) in [
                (123, 0, 7),
                (mask - 42, mask, 7),
                (mask - 42, mask, mask - 6),
                (7, 1, 5),
                (mask, 3, 23),
            ] {
                if !signed && hi >= d {
                    continue;
                }
                let mut t = c.flags(ARITH_MASK);
                t.state.gpr[RAX] = if w == 8 { (lo & 255) | (hi << 8) } else { lo };
                t.state.gpr[RDX] = hi;
                t.state.gpr[RBX] = d;
                o.check(
                    &t,
                    &encoding(w, 0xf6, 0xf7, if signed { 0xfb } else { 0xf3 }),
                )
            }
        }
    }
    for src in 4..8 {
        for dst in 0..8 {
            o.check(&c, &[0x88, 0xc0 | src << 3 | dst])
        }
    }
    for code in [
        &[0x48, 0x89, 0x46, 0x08][..],
        &[0x8a, 0x26],
        &[0x66, 0x89, 0x06],
        &[0x48, 0x8b, 0x44, 0xce, 0xf0],
        &[0x48, 0x8d, 0x05, 0x88, 0, 0, 0],
        &[0x48, 0x8b, 4, 0x25, 0, 2, 0, 0x30],
        &[0x48, 0x0f, 0xbe, 0xc3],
        &[0x0f, 0xb6, 0xc4],
        &[0x48, 0x63, 0xc3],
        &[0x48, 0xb8, 1, 2, 3, 4, 5, 6, 7, 8],
        &[0x48, 0x87, 0xd8],
        &[0x48, 0x87, 0x06],
        &[0x48, 0x0f, 0xc8],
        &[0x0f, 0xcb],
        &[0x66, 0x98],
        &[0x98],
        &[0x48, 0x98],
        &[0x66, 0x99],
        &[0x99],
        &[0x48, 0x99],
        &[0xf8, 0xf9, 0xf5, 0x9f],
        &[0x9e],
        &[0x9c, 0x58],
        &[0x9c, 0xf8, 0x9d],
        &[0x54],
        &[0x54, 0x5c],
        &[0x50, 0x5b],
        &[0x6a, 0xff],
        &[0xff, 0x34, 0x24],
        &[0x8f, 4, 0x24],
        &[0x66, 0x50, 0x66, 0x5b],
        &[0x48, 0x89, 0xe5, 0xc9],
        &[0x0f, 0x1f, 0],
        &[0xf3, 0x0f, 0x1e, 0xfa],
        &[0xf3, 0x90],
        &[0x0f, 0xae, 0xf0],
    ] {
        o.check(&c, code)
    }
    for code in [
        &[0x48, 0x0f, 0xaf, 0xc3][..],
        &[0x48, 0x6b, 0xc3, 0xf9],
        &[0x66, 0x69, 0xc3, 0xff, 0x7f],
    ] {
        o.check(&c.flags(SF | ZF | AF | PF), code)
    }
    for cc in 0..16 {
        for flags in [0, CF, PF, SF, ZF, OF, ARITH_MASK, SF | OF] {
            let mut t = c.clone();
            t.state.rflags = DEFAULT | flags;
            o.check(&t, &[0x0f, 0x40 + cc, 0xc3]);
            o.check(&t, &[0x0f, 0x90 + cc, 0xc4]);
            o.check(&t, &[0x0f, 0x80 + cc, 250, 0, 0, 0]);
        }
    }
    for code in [
        &[0xe8, 251, 0, 0, 0][..],
        &[0xff, 0xd0],
        &[0xff, 0x16],
        &[0xc3],
        &[0xc2, 24, 0],
        &[0xff, 0xe0],
        &[0xe9, 251, 0, 0, 0],
    ] {
        let mut t = c.exit(match code[0] {
            0xc3 | 0xc2 => ExitKind::Ret,
            0xe9 => ExitKind::Continue,
            0xff if code[1] == 0xe0 => ExitKind::IndirectJump,
            _ => ExitKind::Call,
        });
        t.state.gpr[RAX] = TARGET;
        for k in [512, 3584] {
            t.mem[k..k + 8].copy_from_slice(&TARGET.to_le_bytes())
        }
        o.check(&t, code);
    }
    for op in [0xa4, 0xa5, 0xaa, 0xab, 0xa6, 0xae] {
        for df in [0, DF] {
            for rep in [0, 0xf3, 0xf2] {
                for count in [0, 7] {
                    let mut t = c.clone();
                    t.state.rflags |= df;
                    t.state.gpr[RCX] = count;
                    t.mem[1536] = t.mem[512];
                    t.state.gpr[RAX] = t.mem[512] as u64;
                    let mut code = vec![];
                    if rep != 0 {
                        code.push(rep)
                    }
                    code.push(op);
                    o.check(&t, &code);
                    if matches!(op, 0xa5 | 0xab) {
                        for prefix in [0x66, 0x48] {
                            let mut b = code.clone();
                            b.insert(b.len() - 1, prefix);
                            o.check(&t, &b)
                        }
                    }
                }
            }
        }
    }
    for w in [8, 16, 32, 64] {
        for op in [0, 8, 32, 40, 48, 0xfe] {
            let mut code = vec![0xf0];
            code.extend(encoding(w, op, op + 1, if op == 0xfe { 6 } else { 0x1e }));
            o.check(
                &c.flags(if matches!(op, 8 | 32 | 48) { AF } else { 0 }),
                &code,
            );
        }
        for op in [0xb0, 0xc0] {
            let mut code = vec![0xf0];
            code.extend(encoding(w, 0x0f, 0x0f, op + u8::from(w != 8)));
            code.push(0x1e);
            o.check(&c, &code);
            let mut t = c.clone();
            t.mem[512..520].copy_from_slice(&t.state.gpr[0].to_le_bytes());
            o.check(&t, &code)
        }
    }
    bits(o, &c);
    simd(o, &c);
    edges(o, &c)
}
fn bits(o: &mut Oracle, c: &Case) {
    for x in [0, 1, 16, 0x80000001, u64::MAX] {
        let mut t = c.clone();
        t.state.gpr[RBX] = x;
        for op in [0xa3, 0xab, 0xb3, 0xbb] {
            o.check(&t.flags(OF | SF | AF | PF), &[0x48, 0x0f, op, 0xd8])
        }
        for op in [0xbc, 0xbd] {
            if x != 0 {
                o.check(&t.flags(ARITH_MASK & !ZF), &[0x48, 0x0f, op, 0xc3])
            }
            o.check(
                &t.flags(ARITH_MASK & !(ZF | CF)),
                &[0xf3, 0x48, 0x0f, op, 0xc3],
            )
        }
        o.check(&t, &[0xf3, 0x48, 0x0f, 0xb8, 0xc3]);
    }
}
fn simd(o: &mut Oracle, c: &Case) {
    for mode in 0..4 {
        let mut t = c.clone();
        t.state.mxcsr |= mode << 13;
        t.state.fpu_cw |= (mode as u16) << 10;
        o.check(&t, &[0x0f, 0xae, 0x1e, 0xd9, 0x7e, 4]); // stmxcsr, fnstcw
        t.mem[512..516].copy_from_slice(&(0x1f81 | ((3 - mode) << 13)).to_le_bytes());
        t.mem[516..518].copy_from_slice(&(0x037f | ((3 - mode as u16) << 10)).to_le_bytes());
        o.check(&t, &[0x0f, 0xae, 0x16, 0xd9, 0x6e, 4]); // ldmxcsr, fldcw
    }
    for imm in [0, 4, 7, 0xff] {
        o.check(c, &[0x66, 0x0f, 0xc5, 0xc1, imm]);
        o.check(c, &[0x66, 0x0f, 0xc4, 0x06, imm]);
        if std::is_x86_feature_detected!("sse4.1") {
            for op in [0x14, 0x15, 0x16, 0x20, 0x22] {
                for form in [0xc1, 0x06] {
                    o.check(c, &[0x66, 0x0f, 0x3a, op, form, imm]);
                    if matches!(op, 0x16 | 0x22) {
                        o.check(c, &[0x66, 0x48, 0x0f, 0x3a, op, form, imm]);
                    }
                }
            }
        }
    }
    o.check(c, &[0x0f, 0x0d, 0x0e]);
    for hint in 0..4 {
        o.check(c, &[0x0f, 0x18, 0x06 | hint << 3]);
    }
    for op in [
        0x68, 0x69, 0x6a, 0x6d, 0xd5, 0xee, 0xea, 0xde, 0xda, 0x67, 0x63, 0x6b,
    ] {
        for form in [0xc1, 0xc0, 0x06] {
            o.check(c, &[0x66, 0x0f, op, form]);
        }
    }
    if std::is_x86_feature_detected!("ssse3") {
        o.check(c, &[0x66, 0x0f, 0x38, 0, 0xc1]);
    }
    for imm in [0, 0x1b, 0xe4, 0xff] {
        for prefix in [0xf2, 0xf3] {
            o.check(c, &[prefix, 0x0f, 0x70, 0xc1, imm]);
        }
        o.check(c, &[0x66, 0x0f, 0xc6, 0xc1, imm]);
    }
    for (prefix, opcode) in [
        (0xf3, 0xe6),
        (0xf2, 0xe6),
        (0x66, 0xe6),
        (0, 0x5b),
        (0x66, 0x5b),
        (0xf3, 0x5b),
        (0, 0x5a),
        (0x66, 0x5a),
    ] {
        // All rounding directions, with and without denormals-are-zero.
        for control in 0..8 {
            for input in [
                [1.5f64.to_bits(), (-2.75f64).to_bits()],
                [f64::NAN.to_bits(), 2147483648f64.to_bits()],
                [0xc0300000_3fc00000, 0x7fc00001_4f000000],
                [0xffffffff_7fffffff, 0x80000000_80000001],
                [1, 0x80000000_00000001],
            ] {
                let mut t = c.clone();
                t.state.mxcsr |= (control & 3) << 13 | (control >> 2) << 6;
                t.state.xmm[1] = input;
                t.mem[512..520].copy_from_slice(&input[0].to_le_bytes());
                t.mem[520..528].copy_from_slice(&input[1].to_le_bytes());
                for form in [0xc1, 0xc9, 0x06] {
                    let code = [prefix, 0x0f, opcode, form];
                    o.check(&t, &code[usize::from(prefix == 0)..]);
                }
            }
        }
    }
    for prefix in [0, 0x66, 0xf2, 0xf3] {
        for pred in 0..8 {
            for form in [0xc1, 0xc0, 0x06] {
                let mut t = c.clone();
                t.state.xmm[0] = [1f64.to_bits(), 0x7ff80000_7fc00001];
                t.state.xmm[1] = [2f64.to_bits(), (-1f64).to_bits()];
                let code = [prefix, 0x0f, 0xc2, form, pred];
                o.check(&t, &code[usize::from(prefix == 0)..]);
            }
        }
    }
    for prefix in [0, 0x66, 0xf2, 0xf3] {
        let scalar = matches!(prefix, 0xf2 | 0xf3);
        let double = matches!(prefix, 0x66 | 0xf2);
        let mut t = c.clone();
        t.state.xmm[0] = [0x4000000040800000, 0x4010000041000000];
        t.state.xmm[1] = [0x3ff0000040000000, 0x400000003f800000];
        for op in [
            0x10, 0x11, 0x58, 0x59, 0x5c, 0x5e, 0x51, 0x5d, 0x5f, 0x2a, 0x2c, 0x2d, 0x5a, 0x2e,
            0x2f, 0x54, 0x55, 0x56, 0x57, 0x14, 0x15,
        ] {
            if !matches!(op, 0x10 | 0x11 | 0x58 | 0x59 | 0x5c | 0x5e)
                && scalar != matches!(op, 0x51 | 0x5d | 0x5f | 0x2a | 0x2c | 0x2d | 0x5a)
            {
                continue;
            }
            let mut code = vec![];
            if prefix != 0 {
                code.push(prefix)
            }
            code.extend([0x0f, op, 0xc1]);
            o.check(&t, &code);
            if matches!(op, 0x2e | 0x2f) {
                for value in [
                    0,
                    if double {
                        f64::NAN.to_bits()
                    } else {
                        f32::NAN.to_bits() as u64
                    },
                    t.state.xmm[1][0],
                ] {
                    let mut u = t.clone();
                    u.state.xmm[0][0] = value;
                    o.check(&u, &code)
                }
            }
        }
    }
    for op in [
        0x6f, 0x7f, 0xef, 0xdb, 0xdf, 0xeb, 0x60, 0x61, 0x62, 0x6c, 0x74, 0x75, 0x76, 0x64, 0x65,
        0x66, 0xd7, 0xfc, 0xfd, 0xfe, 0xd4, 0xf8, 0xf9, 0xfa, 0xfb, 0xd1, 0xd2, 0xd3, 0xe1, 0xe2,
        0xf1, 0xf2, 0xf3,
    ] {
        o.check(c, &[0x66, 0x0f, op, 0xc1]);
    }
    for op in [0x71, 0x72, 0x73] {
        for sub in [2, 4, 6, 3, 7] {
            if (sub == 4 && op == 0x73) || (matches!(sub, 3 | 7) && op != 0x73) {
                continue;
            }
            for count in [0, 3, 16, 32, 64, 255] {
                o.check(c, &[0x66, 0x0f, op, 0xc0 + 8 * sub, count])
            }
        }
    }
    for code in [
        &[0x66, 0x0f, 0x70, 0xc1, 0x1b][..],
        &[0x0f, 0xc6, 0xc1, 0x93],
        &[0x0f, 0x12, 0xc1],
        &[0x0f, 0x16, 0xc1],
        &[0x66, 0x0f, 0x12, 0x06],
        &[0x66, 0x0f, 0x16, 0x06],
        &[0x0f, 0x13, 0x06],
        &[0x0f, 0x17, 0x06],
        &[0x66, 0x0f, 0x6e, 0xc1],
        &[0x66, 0x48, 0x0f, 0x6e, 0xc1],
        &[0x66, 0x0f, 0x7e, 0xc1],
        &[0xf3, 0x0f, 0x7e, 0xc1],
        &[0xf2, 0x0f, 0x10, 0x06],
        &[0xf3, 0x0f, 0x10, 0x06],
        &[0xf3, 0x0f, 0x6f, 0x06],
        &[0x0f, 0x28, 0x06],
    ] {
        o.check(c, code)
    }
}
fn fuzz(o: &mut Oracle) {
    let mut rng = Random(0x79d152db3f6a9107);
    for _ in 0..2048 {
        let mut t = Case::new();
        for r in &mut t.state.gpr {
            *r = rng.next()
        }
        t.state.gpr[RSP] = DATA + 3584;
        t.state.gpr[RSI] = DATA + 512;
        t.state.rflags = DEFAULT | rng.next() & ARITH_MASK;
        let mut code = Vec::new();
        for _ in 0..4 + rng.next() % 13 {
            let w = 8 << (rng.next() % 4);
            let dst = (rng.next() % 4) as u8;
            let src = (rng.next() % 4) as u8;
            let modrm = if rng.next() % 5 == 0 {
                6 | src << 3
            } else {
                0xc0 | dst | src << 3
            };
            // Every flag consumed later (including CF for ADC/SBB) must be
            // defined. One-bit shifts always define OF, and no op reads AF.
            match rng.next() % 12 {
                0 => {
                    let sub = [4, 5, 7][rng.next() as usize % 3];
                    code.extend(encoding(w, 0xd0, 0xd1, 0xc0 | sub << 3 | dst));
                    t.undefined = AF;
                    continue;
                }
                1 => {
                    code.extend([
                        0x0f,
                        0x90 + (rng.next() % 16) as u8,
                        0xc0 + (rng.next() % 8) as u8,
                    ]);
                    continue;
                }
                2 => {
                    code.extend(encoding(
                        w.max(16),
                        0x0f,
                        0x0f,
                        0x40 + (rng.next() % 16) as u8,
                    ));
                    code.push(0xc0 | dst << 3 | src);
                    continue;
                }
                3 => {
                    let op =
                        [0xfc, 0xf9, 0xfe, 0xd4, 0xef, 0xdb, 0x64, 0x60][rng.next() as usize % 8];
                    code.extend([0x66, 0x0f, op, 0xc0 | dst << 3 | src]);
                    continue;
                }
                4 => {
                    code.extend(encoding(
                        w,
                        0xfe,
                        0xff,
                        0xc0 | dst | ((rng.next() as u8 & 1) << 3),
                    ));
                    t.undefined = 0;
                    continue;
                }
                5 => {
                    let sub = rng.next() as u8 % 8;
                    code.extend(encoding(w, 0x80, 0x83, 0xc0 | sub << 3 | dst));
                    code.push(rng.next() as u8);
                    t.undefined = if matches!(sub, 1 | 4 | 6) { AF } else { 0 };
                    continue;
                }
                _ => (),
            }
            let op = [0, 8, 16, 24, 32, 40, 48, 56, 0x88, 0x84][rng.next() as usize % 10];
            code.extend(encoding(w, op, op + 1, modrm));
            if op != 0x88 {
                t.undefined = if matches!(op, 8 | 32 | 48 | 0x84) {
                    AF
                } else {
                    0
                }
            }
        }
        o.check(&t, &code)
    }
}
fn contracts(o: &mut Oracle) {
    let c = Case::new();
    // Two writes to pinned RAX followed by a divide trap or a rejected
    // instruction must commit the earlier values and precise incoming flags.
    for (suffix, kind, aux) in [
        (&[0x48, 0xf7, 0xf3][..], ExitKind::Trap, 0),
        (&[0xf4], ExitKind::Unimplemented, 1),
    ] {
        let mut t = c.clone();
        t.state.gpr[RAX] = 1;
        t.state.gpr[RBX] = 0;
        let mut s = t.state.clone();
        s.rip += 6;
        s.gpr[RAX] = 3;
        s.rflags = DEFAULT | CF | PF;
        s.exit_kind = kind as u32;
        s.exit_aux = aux;
        let mut bytes = vec![0x48, 0xff, 0xc0, 0x48, 0xff, 0xc0];
        bytes.extend(suffix);
        o.contract(&t, &bytes, s);
    }
    let mut misaligned = c.clone();
    misaligned.state.gpr[RSI] += 15;
    let mut s = misaligned.state.clone();
    s.exit_kind = ExitKind::Trap as u32;
    o.contract(&misaligned, &[0x0f, 0x28, 0x06], s.clone());
    s.exit_kind = ExitKind::Unimplemented as u32;
    s.exit_aux = 3;
    o.contract(&misaligned, &[0x48, 0x87, 0x06], s);
    let mut reserved = c.clone();
    reserved.mem[512..516].copy_from_slice(&0x10000u32.to_le_bytes());
    let mut trapped = reserved.state.clone();
    trapped.exit_kind = ExitKind::Trap as u32;
    o.contract(&reserved, &[0x0f, 0xae, 0x16], trapped);
    let mut mm = c.clone();
    mm.state.x87_st[1] = 0x1122334455667788;
    let mut s = mm.state.clone();
    s.rip += 4;
    s.xmm[0] = [mm.state.x87_st[1], 0];
    if o.tier >= 2 {
        // Seven zero slots and one special (zero exponent, non-zero fraction).
        s.fpu_tw = 0x5559;
    }
    o.contract(&mm, &[0xf3, 0x0f, 0xd6, 0xc1], s);
    for (code, kind, aux) in [
        (&[0x0f, 0xa2][..], ExitKind::Cpuid, 0),
        (&[0x0f, 0x31], ExitKind::Rdtsc, 0),
        (&[0x0f, 1, 0xf9], ExitKind::Rdtsc, 1),
        (&[0x0f, 5], ExitKind::Syscall, IP),
        (&[0x0f, 1, 0xd0], ExitKind::Xgetbv, 0),
        (&[0xcc], ExitKind::Trap, 0),
        (&[0x0f, 0x0b], ExitKind::Trap, 0),
        (&[0xf4], ExitKind::Unimplemented, 1),
    ] {
        let mut s = c.state.clone();
        s.exit_kind = kind as u32;
        s.exit_aux = aux;
        if !matches!(kind, ExitKind::Trap | ExitKind::Unimplemented) {
            s.rip += code.len() as u64
        }
        o.contract(&c, code, s)
    }
    for w in [8, 16, 32, 64] {
        for sub in [0xf3, 0xfb] {
            let mut t = c.clone();
            t.state.gpr[RBX] = 0;
            let mut s = t.state.clone();
            s.exit_kind = ExitKind::Trap as u32;
            o.contract(&t, &encoding(w, 0xf6, 0xf7, sub), s)
        }
    }
    for w in [8, 16, 32, 64] {
        for signed in [false, true] {
            let mut t = c.clone();
            let sign = 1u64 << (w - 1);
            t.state.gpr[RBX] = if signed { u64::MAX } else { 1 };
            t.state.gpr[RDX] = if signed { u64::MAX } else { 1 };
            t.state.gpr[RAX] = if w == 8 {
                if signed { 0xff80 } else { 0x100 }
            } else {
                sign
            };
            let mut s = t.state.clone();
            s.exit_kind = ExitKind::Trap as u32;
            o.contract(
                &t,
                &encoding(w, 0xf6, 0xf7, if signed { 0xfb } else { 0xf3 }),
                s,
            )
        }
    }
    for prefix in [0x64, 0x65] {
        let mut t = c.clone();
        if prefix == 0x64 {
            t.state.fs_base = DATA
        } else {
            t.state.gs_base = DATA
        }
        let code = [prefix, 0x48, 0x8b, 4, 0x25, 0x30, 0, 0, 0];
        let mut s = t.state.clone();
        s.gpr[0] = u64::from_le_bytes(t.mem[48..56].try_into().unwrap());
        s.rip += code.len() as u64;
        o.contract(&t, &code, s)
    }
}

fn edges(o: &mut Oracle, c: &Case) {
    for w in [16, 32, 64] {
        for offset in 1..=16 - w / 8 {
            let mut t = c.clone();
            t.state.gpr[RSI] += offset as u64;
            o.check(&t, &encoding(w, 0, 0x87, 0x1e));
            let mut code = vec![0xf0];
            code.extend(encoding(w, 0, 0x01, 0x1e));
            o.check(&t, &code);
            let mut code = vec![0xf0];
            code.extend(encoding(w, 0, 0x0f, 0xb1));
            code.push(0x1e);
            o.check(&t, &code);
            let at = 512 + offset as usize;
            t.mem[at..at + 8].copy_from_slice(&t.state.gpr[0].to_le_bytes());
            o.check(&t, &code);
        }
    }
    let mut alias = c.clone();
    alias.state.gpr[RCX] = 0x12345678_ffffffff;
    o.check(&alias, &[0x0f, 0xb1, 0xd9]);
    o.check(&alias, &[0x0f, 0xb1, 0xd8]);
    o.check(&alias, &[0x0f, 0xb1, 0xc1]);
    for flags in [0, ZF] {
        for count in [0, 1, 2, 1 << 32] {
            let mut t = c.clone();
            t.state.gpr[RCX] = count;
            t.state.rflags = DEFAULT | flags;
            for op in 0xe0..=0xe3 {
                o.check(&t, &[op, 94]);
                o.check(&t, &[0x67, op, 93]);
            }
            for cc in 0..16 {
                o.check(&t, &[0x70 + cc, 94])
            }
        }
    }
    for code in [
        &[0xeb, 94][..],
        &[0xd9, 0xd0],
        &[0xf3, 0x0f, 0x1e, 0xfb],
        &[0x0f, 0xae, 0xe8],
        &[0x0f, 0xae, 0xf8],
        &[0xfd],
        &[0xfd, 0xfc],
        &[0x67, 0x48, 0x8b, 0x06],
        &[0x48, 0x8d, 4, 0x25, 0xff, 0xff, 0xff, 0xff],
        &[0x67, 0x48, 0x8d, 4, 0x25, 0xff, 0xff, 0xff, 0xff],
        &[0x48, 0xa1, 0, 2, 0, 0x30, 0, 0, 0, 0],
        &[0x0f, 0xb1, 0xd9],
        &[0x0f, 0xc1, 0xc0],
        &[0x86, 0xe0],
        &[0x48, 0x83, 0xd0, 0xff],
        &[0x48, 0x83, 0xd8, 0x80],
        &[0x4c, 0x8b, 0x56, 7],
        &[0x4d, 0x89, 0xd7],
        &[0x45, 0x8a, 0xd7],
        &[0x45, 0x88, 0xf9],
        &[0x40, 0x88, 0xe6],
        &[0xf0, 0x48, 0xff, 0x0e],
        &[0x67, 0xf3, 0xa4],
        &[0xd1, 0xf0],
        &[0x48, 0x0f, 0xa5, 0xd8],
        &[0x0f, 0xad, 0xda],
    ] {
        let undefined = if code == [0xd1, 0xf0] {
            AF
        } else if code.contains(&0x0f) && matches!(code[code.len() - 2], 0xa5 | 0xad) {
            AF | OF
        } else {
            0
        };
        o.check(&c.flags(undefined), code);
    }
    for v in [0, 1, 63, 64, 65, u64::MAX] {
        let mut t = c.clone();
        t.state.gpr[RCX] = v;
        o.check(&t.flags(OF | SF | AF | PF), &[0x48, 0x0f, 0xab, 0x0e]);
    }
    o.check(c, &[0x66, 0x0f, 0x28, 0xc1]);
    let mut nan = c.clone();
    nan.state.xmm[0] = [0, 0xfff80000_00000007];
    nan.state.xmm[1] = [0, 0x7ff00000_00000005];
    o.check(&nan, &[0x66, 0x0f, 0x5e, 0xc1]);
    nan.state.xmm[0] = [0x7fc00001_00000000, 0xff800000_40000000];
    nan.state.xmm[1] = [0x7f800001_00000000, 0xff800000_40800000];
    o.check(&nan, &[0x0f, 0x5e, 0xc1]);
    for val in [
        0.0f64,
        -0.0,
        0.5,
        1.5,
        -2.5,
        2147483648.0,
        1e100,
        f64::INFINITY,
        f64::NAN,
    ] {
        for mode in 0..4 {
            let mut t = c.clone();
            t.state.mxcsr |= mode << 13;
            t.state.xmm[1][0] = val.to_bits();
            t.state.xmm[0][0] = 0;
            for op in [0x2c, 0x2d, 0x5d, 0x5f, 0x51, 0x5e, 0x5a] {
                o.check(&t, &[0xf2, 0x0f, op, 0xc1]);
                if matches!(op, 0x2c | 0x2d) {
                    o.check(&t, &[0xf2, 0x48, 0x0f, op, 0xc1])
                }
            }
        }
    }
}

fn traces(o: &mut Oracle) {
    let c = Case::new();
    // Consecutive unary descriptors preserve carry. BT and ROL can
    // override it between them, even when the old descriptor was DEC.
    for carry in [0u64, 1] {
        for first in [
            &[0xfe, 0xc0][..],
            &[0x66, 0xff, 0xc9],
            &[0xff, 0xc0],
            &[0x48, 0xff, 0xc9],
        ] {
            for mid in [&[][..], &[0x0f, 0xba, 0xe2, 0], &[0xd1, 0xc2]] {
                let mut t = Case::new();
                t.state.gpr[RBX] = carry.wrapping_neg();
                t.state.gpr[RDX] = if carry == 0 { 0x80000001 } else { 0 };
                let code = [
                    &[0x83, 0xc3, 1][..],
                    first,
                    mid,
                    &[0xff, 0xc9, 0x83, 0xd0, 0],
                ]
                .concat();
                o.check(&t, &code);
            }
        }
    }
    // Seven iterations. DEC preserves the carry from ADD.
    o.check(&c, &[0x48, 0x01, 0xd8, 0x48, 0xff, 0xc9, 0x75, 0xf8]);
    // Skip the padding byte, increment EAX until CMP sees seven.
    o.check(
        &c,
        &[
            0x31, 0xc0, 0xeb, 1, 0x90, 0xff, 0xc0, 0x83, 0xf8, 7, 0x75, 0xf9,
        ],
    );
    // LOOP updates the implicit counter and preserves arithmetic flags.
    o.check(&c, &[0x48, 0x01, 0xd8, 0xe2, 0xfb]);
    // Six hot registers, including the high byte and SIMD/GPR transfers.
    let mut code = Vec::new();
    for _ in 0..4 {
        code.extend([
            0x48, 0x01, 0xd8, 0x48, 0x01, 0xca, 0x49, 0x01, 0xf8, 0x80, 0xc4, 1, 0x66, 0x48, 0x0f,
            0x6e, 0xc0, 0x66, 0x48, 0x0f, 0x7e, 0xc3,
        ]);
    }
    o.check(&c, &code);
    // Live carry across the loop back edge, high-byte aliases and variable
    // shift counts (including zero after masking).
    o.check(&c, &[0x48, 0x11, 0xd8, 0x48, 0xff, 0xc9, 0x75, 0xf8]);
    for count in [0, 1, 5, 31, 32, 63, 64, 255] {
        let mut t = c.clone();
        t.state.gpr[RCX] = count;
        for m in [0xe0, 0xe8, 0xf8] {
            o.check(&t, &[0x48, 0xd3, m, 0x48, 0x01, 0xd8]);
            o.check(&t, &[0x66, 0xd3, m, 0x48, 0x01, 0xd8]);
        }
    }
    o.check(&c, &[0x48, 0x0f, 0xaf, 0xc3, 0x48, 0x01, 0xd8]);
    o.check(
        &c,
        &[
            0x48, 0x01, 0xd8, 0x48, 0x89, 4, 0x24, 0x48, 0x8b, 0x14, 0x24,
        ],
    );
    for op in [
        &[0x48, 0xd3, 0xc0][..],
        &[0xd3, 0xc8],
        &[0x66, 0xd3, 0xc0],
        &[0x48, 0x0f, 0xad, 0xd8],
        &[0x48, 0x0f, 0xbc, 0xc3],
        &[0x48, 0x0f, 0xbd, 0xc3],
        &[0x48, 0x0f, 0xab, 0xd8],
        &[0xf3, 0x48, 0x0f, 0xb8, 0xc3],
        &[0x66, 0x0f, 0x2e, 0xc1],
        &[0xf9, 0x9e],
    ] {
        let mut code = op.to_vec();
        code.extend([0x48, 0x01, 0xd8]);
        o.check(&c, &code);
    }
    // A branch directly into SETcc must not reuse the skipped CMP's NZCV.
    o.check(&c, &[0x74, 3, 0x48, 0x39, 0xc8, 0x0f, 0x94, 0xc0]);
    for cc in 0..16 {
        for value in [0, 7, 8, u64::MAX, 1 << 63] {
            let mut t = c.clone();
            t.state.gpr[RAX] = value;
            // Both internal join and external taken edge, all predicates.
            o.check(
                &t,
                &[
                    0x48,
                    0x39,
                    0xc8,
                    0x70 + cc,
                    3,
                    0x48,
                    0xff,
                    0xc2,
                    0x48,
                    0x01,
                    0xd8,
                ],
            );
            o.check(&t, &[0x48, 0x39, 0xc8, 0x70 + cc, 91]);
            o.check(
                &t,
                &[0x48, 0x39, 0xc8, 0x0f, 0x90 + cc, 0xc4, 0x48, 0x01, 0xd8],
            );
            o.check(
                &t,
                &[
                    0x48,
                    0x39,
                    0xc8,
                    0x48,
                    0x0f,
                    0x40 + cc,
                    0xc3,
                    0x48,
                    0x01,
                    0xd8,
                ],
            );
        }
    }
}

fn persistent(o: &mut Oracle) {
    // 20 outer x 32 inner trips, 12 distinct arithmetic blocks per trip.
    let mut nested = vec![0xb9, 20, 0, 0, 0, 0xeb, 0];
    let outer = nested.len();
    nested.extend([0xba, 32, 0, 0, 0, 0xeb, 0]);
    let inner = nested.len();
    for _ in 0..12 {
        nested.extend([0x48, 0x01, 0xd8, 0xeb, 0])
    }
    nested.extend([
        0xff,
        0xca,
        0x75,
        (inner as i32 - nested.len() as i32 - 4) as u8,
    ]);
    nested.extend([
        0xff,
        0xc9,
        0x75,
        (outer as i32 - nested.len() as i32 - 4) as u8,
    ]);
    nested.push(0x90);
    o.tier = 3;
    o.check(&Case::new(), &nested);
    // Carry across each link, high and low vector halves, both sides
    // of the v13 boundary. Restore RSP before leaving the snippet.
    let mut pressure = Vec::new();
    for k in 0..16u8 {
        pressure.extend([0x48 | (k >> 3), 0x83, 0xd0 | (k & 7), 1]); // adc r64,1
        pressure.push(0x66);
        let src = (k + 1) % 16;
        let rex = 0x40 | ((k >> 3) << 2) | (src >> 3);
        if rex != 0x40 {
            pressure.push(rex)
        }
        pressure.extend([0x0f, 0xd4, 0xc0 | ((k & 7) << 3) | (src & 7), 0xeb, 0]);
    }
    pressure.extend([0x48, 0x83, 0xec, 1]);
    o.check(&Case::new(), &pressure);
    o.tier = 4;
    // Direct CALL through a patched B and inline RET to its continuation.
    o.check(
        &Case::new(),
        &[0xe8, 2, 0, 0, 0, 0xeb, 4, 0x48, 0xff, 0xc0, 0xc3],
    );
    let mut c = Case::new();
    c.mem[512..520].copy_from_slice(&(IP + 4).to_le_bytes());
    c.mem[520..528].copy_from_slice(&(IP + 10).to_le_bytes());
    o.tier = 5;
    // CALL [RSI], JMP [RSI+8], RET. Every transfer must hit in one entry.
    o.check(
        &c,
        &[
            0xff, 0x16, 0xeb, 10, 0x48, 0xff, 0xc0, 0xff, 0x66, 8, 0x48, 0xff, 0xc3, 0xc3,
        ],
    );
    for mode in [6, 7] {
        o.tier = mode;
        o.check(&c, &[0xff, 0x26, 0xeb, 0, 0xb8, 23, 0, 0, 0]);
    }
    o.tier = 8;
    o.check(&c, &[0xff, 0x16, 0xeb, 4, 0x48, 0xff, 0xc0, 0xc3]);
    o.tier = 2;
}

fn v2_isa_extensions(o: &mut Oracle) {
    let mut base = Case::new();
    // Populate non-zero ymm_hi and finite normal FP values in xmm0..xmm3 / ymm_hi for FMA/AVX tests.
    let mut rng = Random(0xfeed_face_dead_beef);
    for v in &mut base.state.ymm_hi {
        *v = [rng.next(), rng.next()];
    }
    let f32_a = u32::from_le_bytes(1.5f32.to_le_bytes()) as u64
        | ((u32::from_le_bytes((-2.25f32).to_le_bytes()) as u64) << 32);
    let f32_b = u32::from_le_bytes(3.75f32.to_le_bytes()) as u64
        | ((u32::from_le_bytes((-0.5f32).to_le_bytes()) as u64) << 32);
    let f64_a = (-1.75f64).to_bits();
    let f64_b = 2.5f64.to_bits();
    let mut fp_case = base.clone();
    fp_case.state.xmm[0] = [f32_a, f32_b];
    fp_case.state.xmm[1] = [f32_b, f32_a];
    fp_case.state.xmm[2] = [f32_a ^ 0x0080_0000, f32_b ^ 0x0080_0000];
    fp_case.state.ymm_hi[0] = [f32_b, f32_a];
    fp_case.state.ymm_hi[1] = [f32_a, f32_b];
    fp_case.state.ymm_hi[2] = [f32_b ^ 0x0080_0000, f32_a ^ 0x0080_0000];
    let mut f64_case = base.clone();
    f64_case.state.xmm[0] = [f64_a, f64_b];
    f64_case.state.xmm[1] = [f64_b, f64_a];
    f64_case.state.xmm[2] = [0.625f64.to_bits(), (-3.125f64).to_bits()];
    f64_case.state.ymm_hi[0] = [f64_b, f64_a];
    f64_case.state.ymm_hi[1] = [f64_a, f64_b];
    f64_case.state.ymm_hi[2] = [(-0.25f64).to_bits(), 4.5f64.to_bits()];

    // ---- 1. BMI1 & BMI2 (32-bit & 64-bit, reg & mem, edge cases) ----
    let bmi_undef = PF | AF;
    let bextr_undef = SF | PF | AF;
    // ANDN r32/r64 (reg & [rsi])
    o.check(&base.flags(bmi_undef), &[0xc4, 0xe2, 0x70, 0xf2, 0xc2]); // andn eax, ecx, edx
    o.check(&base.flags(bmi_undef), &[0xc4, 0xe2, 0xf0, 0xf2, 0xc2]); // andn rax, rcx, rdx
    o.check(&base.flags(bmi_undef), &[0xc4, 0xe2, 0xf0, 0xf2, 0x06]); // andn rax, rcx, [rsi]
    // BLSI, BLSMSK, BLSR (reg & [rsi], plus zero input edge case)
    for src_zero in [false, true] {
        let mut t = base.flags(bmi_undef);
        if src_zero {
            t.state.gpr[RCX] = 0;
            t.state.gpr[RAX] = 0;
        }
        o.check(&t, &[0xc4, 0xe2, 0x78, 0xf3, 0xd9]); // blsi eax, ecx
        o.check(&t, &[0xc4, 0xe2, 0xf8, 0xf3, 0xd9]); // blsi rax, rcx
        o.check(&t, &[0xc4, 0xe2, 0xf8, 0xf3, 0xd8]); // blsi rax, rax (aliased!)
        o.check(&t, &[0xc4, 0xe2, 0xf8, 0xf3, 0x1e]); // blsi rax, [rsi]
        o.check(&t, &[0xc4, 0xe2, 0x78, 0xf3, 0xd1]); // blsmsk eax, ecx
        o.check(&t, &[0xc4, 0xe2, 0xf8, 0xf3, 0xd1]); // blsmsk rax, rcx
        o.check(&t, &[0xc4, 0xe2, 0x78, 0xf3, 0xc9]); // blsr eax, ecx
        o.check(&t, &[0xc4, 0xe2, 0xf8, 0xf3, 0xc9]); // blsr rax, rcx
        o.check(&t, &[0xc4, 0xe2, 0xf8, 0xf3, 0xc8]); // blsr rax, rax (aliased!)
    }
    // BEXTR r32/r64 across normal, len=0, start>=w, len>=w
    for ctrl in [0x0804u64, 0x0004, 0x1040, 0x4004, 0xff00, 0x2010] {
        let mut t = base.flags(bextr_undef);
        t.state.gpr[RDX] = ctrl;
        o.check(&t, &[0xc4, 0xe2, 0x68, 0xf7, 0xc1]); // bextr eax, ecx, edx
        o.check(&t, &[0xc4, 0xe2, 0xe8, 0xf7, 0xc1]); // bextr rax, rcx, rdx
        o.check(&t, &[0xc4, 0xe2, 0xe8, 0xf7, 0x06]); // bextr rax, [rsi], rdx
    }
    // BZHI r32/r64 across n=0, n=7, n=32, n=64, n=255
    for idx in [0u64, 7, 31, 32, 63, 64, 255] {
        let mut t = base.flags(bmi_undef);
        t.state.gpr[RDX] = idx;
        o.check(&t, &[0xc4, 0xe2, 0x68, 0xf5, 0xc1]); // bzhi eax, ecx, edx
        o.check(&t, &[0xc4, 0xe2, 0xe8, 0xf5, 0xc1]); // bzhi rax, rcx, rdx
        o.check(&t, &[0xc4, 0xe2, 0xe8, 0xf5, 0x06]); // bzhi rax, [rsi], rdx
    }
    // SHLX, SHRX, SARX, RORX, MULX (zero flags modified!)
    for cnt in [0u64, 1, 13, 31, 37, 63] {
        let mut t = base.clone();
        t.state.gpr[RDX] = cnt;
        o.check(&t, &[0xc4, 0xe2, 0x69, 0xf7, 0xc1]); // shlx eax, ecx, edx
        o.check(&t, &[0xc4, 0xe2, 0xe9, 0xf7, 0xc1]); // shlx rax, rcx, rdx
        o.check(&t, &[0xc4, 0xe2, 0x6b, 0xf7, 0xc1]); // shrx eax, ecx, edx
        o.check(&t, &[0xc4, 0xe2, 0xeb, 0xf7, 0xc1]); // shrx rax, rcx, rdx
        o.check(&t, &[0xc4, 0xe2, 0x6a, 0xf7, 0xc1]); // sarx eax, ecx, edx
        o.check(&t, &[0xc4, 0xe2, 0xea, 0xf7, 0xc1]); // sarx rax, rcx, rdx
    }
    o.check(&base, &[0xc4, 0xe3, 0x7b, 0xf0, 0xc1, 0x09]); // rorx eax, ecx, 9
    o.check(&base, &[0xc4, 0xe3, 0xfb, 0xf0, 0xc1, 0x1d]); // rorx rax, rcx, 29
    o.check(&base, &[0xc4, 0xe3, 0xfb, 0xf0, 0x06, 0x07]); // rorx rax, [rsi], 7
    o.check(&base, &[0xc4, 0xe2, 0x73, 0xf6, 0xc1]); // mulx eax, ecx, ecx (hi=eax, lo=ecx)
    o.check(&base, &[0xc4, 0xe2, 0xf3, 0xf6, 0xc1]); // mulx rax, rcx, rcx
    o.check(&base, &[0xc4, 0xe2, 0xfb, 0xf6, 0xc3]); // mulx rax, rax, rbx (hi==lo!)
    o.check(&base, &[0xc4, 0xe2, 0xeb, 0xf6, 0x06]); // mulx rax, rdx, [rsi] (lo==rdx!)

    // ---- 2. SSE4.2 Hardware CRC32 (8/16/32/64-bit, reg & mem) ----
    o.check(&base, &[0xf2, 0x0f, 0x38, 0xf0, 0xc1]); // crc32 eax, cl
    o.check(&base, &[0xf2, 0x0f, 0x38, 0xf0, 0xc5]); // crc32 eax, ch (high byte!)
    o.check(&base, &[0xf2, 0x66, 0x0f, 0x38, 0xf1, 0xc1]); // crc32 eax, cx
    o.check(&base, &[0xf2, 0x0f, 0x38, 0xf1, 0xc1]); // crc32 eax, ecx
    o.check(&base, &[0xf2, 0x48, 0x0f, 0x38, 0xf1, 0xc1]); // crc32 rax, rcx
    o.check(&base, &[0xf2, 0x0f, 0x38, 0xf0, 0x06]); // crc32 eax, byte [rsi]
    o.check(&base, &[0xf2, 0x48, 0x0f, 0x38, 0xf1, 0x06]); // crc32 rax, qword [rsi]

    // ---- 3. SSSE3 (PSHUFB, PABS*, PALIGNR, PHADD*, PHSUB*, PSIGN*) ----
    let mut shuf_case = base.clone();
    // Mix indices 0..15, bits [6:4] set (0x35 -> 5), and bit 7 set (0x80, 0xff -> 0).
    shuf_case.state.xmm[1] = [0x8035_1200_ff7a_0401, 0x0f0e_4381_2211_9900];
    o.check(&shuf_case, &[0x66, 0x0f, 0x38, 0x00, 0xc1]); // pshufb xmm0, xmm1
    o.check(&base, &[0x66, 0x0f, 0x38, 0x00, 0x06]); // pshufb xmm0, [rsi]
    o.check(&base, &[0x66, 0x0f, 0x38, 0x1c, 0xc1]); // pabsb xmm0, xmm1
    o.check(&base, &[0x66, 0x0f, 0x38, 0x1d, 0xc1]); // pabsw xmm0, xmm1
    o.check(&base, &[0x66, 0x0f, 0x38, 0x1e, 0xc1]); // pabsd xmm0, xmm1
    for imm in [0u8, 1, 7, 15, 16, 20, 32] {
        o.check(&base, &[0x66, 0x0f, 0x3a, 0x0f, 0xc1, imm]); // palignr xmm0, xmm1, imm
    }
    o.check(&base, &[0x66, 0x0f, 0x38, 0x01, 0xc1]); // phaddw xmm0, xmm1
    o.check(&base, &[0x66, 0x0f, 0x38, 0x02, 0xc1]); // phaddd xmm0, xmm1
    o.check(&base, &[0x66, 0x0f, 0x38, 0x05, 0xc1]); // phsubw xmm0, xmm1
    o.check(&base, &[0x66, 0x0f, 0x38, 0x06, 0xc1]); // phsubd xmm0, xmm1
    o.check(&base, &[0x66, 0x0f, 0x38, 0x08, 0xc1]); // psignb xmm0, xmm1
    o.check(&base, &[0x66, 0x0f, 0x38, 0x09, 0xc1]); // psignw xmm0, xmm1
    o.check(&base, &[0x66, 0x0f, 0x38, 0x0a, 0xc1]); // psignd xmm0, xmm1

    // ---- 4. SSE4.1 / SSE4.2 (PMOVSX/ZX, PMULLD, PMAX/MIN, PCMPEQQ/GTQ, PINSR/PEXTR, PTEST, BLEND, ROUND) ----
    for op in [0x20u8, 0x21, 0x22, 0x23, 0x24, 0x25, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35] {
        o.check(&base, &[0x66, 0x0f, 0x38, op, 0xc1]); // pmovsx*/pmovzx* xmm0, xmm1
        o.check(&base, &[0x66, 0x0f, 0x38, op, 0x06]); // pmovsx*/pmovzx* xmm0, [rsi]
    }
    for op in [0x40u8, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f, 0x29, 0x37] {
        o.check(&base, &[0x66, 0x0f, 0x38, op, 0xc1]); // pmulld, pmin/pmax*, pcmpeqq, pcmpgtq
    }
    o.check(&base, &[0x66, 0x0f, 0x3a, 0x20, 0xc0, 0x05]); // pinsrb xmm0, eax, 5
    o.check(&base, &[0x66, 0x0f, 0xc4, 0xc0, 0x03]); // pinsrw xmm0, eax, 3
    o.check(&base, &[0x66, 0x0f, 0x3a, 0x22, 0xc0, 0x02]); // pinsrd xmm0, eax, 2
    o.check(&base, &[0x66, 0x48, 0x0f, 0x3a, 0x22, 0xc0, 0x01]); // pinsrq xmm0, rax, 1
    o.check(&base, &[0x66, 0x0f, 0x3a, 0x14, 0xc0, 0x05]); // pextrb eax, xmm0, 5
    o.check(&base, &[0x66, 0x0f, 0xc5, 0xc0, 0x03]); // pextrw eax, xmm0, 3
    o.check(&base, &[0x66, 0x0f, 0x3a, 0x16, 0xc0, 0x02]); // pextrd eax, xmm0, 2
    o.check(&base, &[0x66, 0x48, 0x0f, 0x3a, 0x16, 0xc0, 0x01]); // pextrq rax, xmm0, 1
    // PTEST across all 4 (ZF, CF) combinations
    for (a_val, b_val) in [
        ([0u64, 0], [0u64, 0]),
        ([0xffu64, 0], [0x0fu64, 0]),
        ([0x0fu64, 0], [0xf0u64, 0]),
        ([0x0fu64, 0], [0xffu64, 0]),
    ] {
        let mut t = base.clone();
        t.state.xmm[0] = a_val;
        t.state.xmm[1] = b_val;
        o.check(&t, &[0x66, 0x0f, 0x38, 0x17, 0xc1]); // ptest xmm0, xmm1
    }
    o.check(&base, &[0x66, 0x0f, 0x38, 0x10, 0xcb]); // pblendvb xmm1, xmm3, xmm0
    o.check(&base, &[0x66, 0x0f, 0x38, 0x14, 0xcb]); // blendvps xmm1, xmm3, xmm0
    o.check(&base, &[0x66, 0x0f, 0x38, 0x15, 0xcb]); // blendvpd xmm1, xmm3, xmm0
    o.check(&base, &[0x66, 0x0f, 0x3a, 0x0c, 0xc1, 0x0a]); // blendps xmm0, xmm1, 0xa
    o.check(&base, &[0x66, 0x0f, 0x3a, 0x0d, 0xc1, 0x02]); // blendpd xmm0, xmm1, 0x2
    o.check(&base, &[0x66, 0x0f, 0x3a, 0x0e, 0xc1, 0xa5]); // pblendw xmm0, xmm1, 0xa5
    for mode in 0u8..4 {
        o.check(&fp_case, &[0x66, 0x0f, 0x3a, 0x08, 0xc1, mode]); // roundps xmm0, xmm1, mode
        o.check(&fp_case, &[0x66, 0x0f, 0x3a, 0x0a, 0xc1, mode]); // roundss xmm0, xmm1, mode
        o.check(&f64_case, &[0x66, 0x0f, 0x3a, 0x09, 0xc1, mode]); // roundpd xmm0, xmm1, mode
        o.check(&f64_case, &[0x66, 0x0f, 0x3a, 0x0b, 0xc1, mode]); // roundsd xmm0, xmm1, mode
    }

    // ---- 5. AVX / AVX2 / FMA3 (128-bit zeroing ymm_hi + 256-bit full YMM!) ----
    o.check(&base, &[0xc5, 0xf8, 0x77]); // vzeroupper
    o.check(&base, &[0xc5, 0xfc, 0x77]); // vzeroall
    o.check(&base, &[0xc5, 0xfa, 0x6f, 0x06]); // vmovdqu xmm0, [rsi] (zeroes ymm_hi[0]!)
    o.check(&base, &[0xc5, 0xfe, 0x6f, 0x06]); // vmovdqu ymm0, [rsi] (loads 256-bit!)
    o.check(&base, &[0xc5, 0xfe, 0x7f, 0x07]); // vmovdqu [rdi], ymm0 (stores 256-bit!)
    o.check(&base, &[0xc5, 0xf1, 0xef, 0xc2]); // vpxor xmm0, xmm1, xmm2 (128-bit)
    o.check(&base, &[0xc5, 0xf5, 0xef, 0xc2]); // vpxor ymm0, ymm1, ymm2 (256-bit)
    o.check(&base, &[0xc5, 0xf5, 0xfe, 0xc2]); // vpaddd ymm0, ymm1, ymm2 (256-bit)
    o.check(&base, &[0xc5, 0xf5, 0xfa, 0xc2]); // vpsubd ymm0, ymm1, ymm2 (256-bit)
    o.check(&base, &[0xc4, 0xe2, 0x75, 0x40, 0xc2]); // vpmulld ymm0, ymm1, ymm2 (256-bit)
    o.check(&base, &[0xc4, 0xe2, 0x75, 0x00, 0xc2]); // vpshufb ymm0, ymm1, ymm2 (256-bit)
    o.check(&base, &[0xc5, 0xfd, 0x70, 0xc1, 0x39]); // vpshufd ymm0, ymm1, 0x39 (256-bit)
    o.check(&base, &[0xc5, 0xf5, 0x72, 0xf1, 0x05]); // vpslld ymm1, ymm1, 5 (256-bit)
    o.check(&base, &[0xc5, 0xf5, 0x72, 0xd1, 0x05]); // vpsrld ymm1, ymm1, 5 (256-bit)
    o.check(&base, &[0xc4, 0xe2, 0x7d, 0x58, 0xc1]); // vpbroadcastd ymm0, xmm1
    o.check(&base, &[0xc4, 0xe2, 0x7d, 0x59, 0x06]); // vpbroadcastq ymm0, [rsi]
    o.check(&fp_case, &[0xc5, 0xf4, 0x58, 0xc2]); // vaddps ymm0, ymm1, ymm2
    o.check(&fp_case, &[0xc5, 0xf4, 0x59, 0xc2]); // vmulps ymm0, ymm1, ymm2
    o.check(&f64_case, &[0xc5, 0xf5, 0x5c, 0xc2]); // vsubpd ymm0, ymm1, ymm2
    o.check(&f64_case, &[0xc5, 0xf5, 0x5e, 0xc2]); // vdivpd ymm0, ymm1, ymm2
    o.check(&fp_case, &[0xc5, 0xf2, 0x58, 0xc2]); // vaddss xmm0, xmm1, xmm2
    o.check(&f64_case, &[0xc5, 0xf3, 0x59, 0xc2]); // vmulsd xmm0, xmm1, xmm2
    // FMA3: 128-bit & 256-bit packed + scalar (FMADD, FMSUB, FNMADD, FNMSUB)
    for op in [0x98u8, 0xa8, 0xb8, 0x9a, 0xaa, 0xba, 0x9c, 0xac, 0xbc, 0x9e, 0xae, 0xbe] {
        o.check(&fp_case, &[0xc4, 0xe2, 0x71, op, 0xc2]); // vfm*ps xmm0, xmm1, xmm2 (128)
        o.check(&fp_case, &[0xc4, 0xe2, 0x75, op, 0xc2]); // vfm*ps ymm0, ymm1, ymm2 (256)
        o.check(&f64_case, &[0xc4, 0xe2, 0xf1, op, 0xc2]); // vfm*pd xmm0, xmm1, xmm2 (128)
        o.check(&f64_case, &[0xc4, 0xe2, 0xf5, op, 0xc2]); // vfm*pd ymm0, ymm1, ymm2 (256)
    }
    for op in [0x99u8, 0xa9, 0xb9, 0x9b, 0xab, 0xbb, 0x9d, 0xad, 0xbd, 0x9f, 0xaf, 0xbf] {
        o.check(&fp_case, &[0xc4, 0xe2, 0x71, op, 0xc2]); // vfm*ss xmm0, xmm1, xmm2
        o.check(&f64_case, &[0xc4, 0xe2, 0xf1, op, 0xc2]); // vfm*sd xmm0, xmm1, xmm2
    }
    // Baseline SSE2/SSE3 + extended AVX2 coverage (SQRTPS/PD, PMULUDQ, PMADDWD, PAVGB/W, PSADBW, MOVMSK*, VBROADCASTSS/SD, VEXTRACT/VINSERT/VPERMQ)
    o.check(&fp_case, &[0x0f, 0x51, 0xc1]); // sqrtps xmm0, xmm1
    o.check(&f64_case, &[0x66, 0x0f, 0x51, 0xc1]); // sqrtpd xmm0, xmm1
    o.check(&fp_case, &[0x0f, 0x5d, 0xc1]); // minps xmm0, xmm1
    o.check(&fp_case, &[0x0f, 0x5f, 0xc1]); // maxps xmm0, xmm1
    o.check(&f64_case, &[0x66, 0x0f, 0x5d, 0xc1]); // minpd xmm0, xmm1
    o.check(&f64_case, &[0x66, 0x0f, 0x5f, 0xc1]); // maxpd xmm0, xmm1
    o.check(&base, &[0x66, 0x0f, 0xf4, 0xc1]); // pmuludq xmm0, xmm1
    o.check(&base, &[0x66, 0x0f, 0xf5, 0xc1]); // pmaddwd xmm0, xmm1
    o.check(&base, &[0x66, 0x0f, 0xe5, 0xc1]); // pmulhw xmm0, xmm1
    o.check(&base, &[0x66, 0x0f, 0xe4, 0xc1]); // pmulhuw xmm0, xmm1
    o.check(&base, &[0x66, 0x0f, 0xe0, 0xc1]); // pavgb xmm0, xmm1
    o.check(&base, &[0x66, 0x0f, 0xe3, 0xc1]); // pavgw xmm0, xmm1
    o.check(&base, &[0x66, 0x0f, 0xf6, 0xc1]); // psadbw xmm0, xmm1
    o.check(&base, &[0x0f, 0x50, 0xc1]); // movmskps eax, xmm1
    o.check(&base, &[0x66, 0x0f, 0x50, 0xc1]); // movmskpd eax, xmm1
    o.check(&base, &[0xf2, 0x0f, 0x12, 0xc1]); // movddup xmm0, xmm1
    o.check(&base, &[0xf3, 0x0f, 0x16, 0xc1]); // movshdup xmm0, xmm1
    o.check(&base, &[0xf3, 0x0f, 0x12, 0xc1]); // movsldup xmm0, xmm1
    o.check(&fp_case, &[0xf2, 0x0f, 0x7c, 0xc1]); // haddps xmm0, xmm1
    o.check(&fp_case, &[0xf2, 0x0f, 0x7d, 0xc1]); // hsubps xmm0, xmm1
    o.check(&f64_case, &[0x66, 0x0f, 0x7c, 0xc1]); // haddpd xmm0, xmm1
    o.check(&f64_case, &[0x66, 0x0f, 0x7d, 0xc1]); // hsubpd xmm0, xmm1
    o.check(&fp_case, &[0xf2, 0x0f, 0xd0, 0xc1]); // addsubps xmm0, xmm1
    o.check(&f64_case, &[0x66, 0x0f, 0xd0, 0xc1]); // addsubpd xmm0, xmm1
    o.check(&fp_case, &[0xc4, 0xe2, 0x7d, 0x18, 0x06]); // vbroadcastss ymm0, [rsi]
    o.check(&fp_case, &[0xc4, 0xe2, 0x7d, 0x18, 0xc1]); // vbroadcastss ymm0, xmm1
    o.check(&f64_case, &[0xc4, 0xe2, 0x7d, 0x19, 0x06]); // vbroadcastsd ymm0, [rsi]
    o.check(&fp_case, &[0xc4, 0xe2, 0x7d, 0x1a, 0x06]); // vbroadcastf128 ymm0, [rsi]
    o.check(&fp_case, &[0xc5, 0xfc, 0x51, 0xc1]); // vsqrtps ymm0, ymm1
    o.check(&f64_case, &[0xc5, 0xfd, 0x51, 0xc1]); // vsqrtpd ymm0, ymm1
    o.check(&fp_case, &[0xc5, 0xf4, 0x5d, 0xc2]); // vminps ymm0, ymm1, ymm2
    o.check(&fp_case, &[0xc5, 0xf4, 0x5f, 0xc2]); // vmaxps ymm0, ymm1, ymm2
    o.check(&base, &[0xc5, 0xf5, 0xf4, 0xc2]); // vpmuludq ymm0, ymm1, ymm2
    o.check(&base, &[0xc5, 0xf5, 0xf5, 0xc2]); // vpmaddwd ymm0, ymm1, ymm2
    o.check(&base, &[0xc5, 0xf5, 0x67, 0xc2]); // vpackuswb ymm0, ymm1, ymm2
    o.check(&fp_case, &[0xc4, 0xe3, 0x7d, 0x19, 0xc8, 0x01]); // vextractf128 xmm0, ymm1, 1
    o.check(&fp_case, &[0xc4, 0xe3, 0x75, 0x18, 0xc2, 0x01]); // vinsertf128 ymm0, ymm1, xmm2, 1
    o.check(&f64_case, &[0xc4, 0xe3, 0xfd, 0x00, 0xc1, 0x1b]); // vpermq ymm0, ymm1, 0x1b
    o.check(&fp_case, &[0xc5, 0xf4, 0xc6, 0xc2, 0x4e]); // vshufps ymm0, ymm1, ymm2, 0x4e
    o.check(&fp_case, &[0xc5, 0xfc, 0x50, 0xc1]); // vmovmskps eax, ymm1
    o.check(&base, &[0xc5, 0xfd, 0xd7, 0xc1]); // vpmovmskb eax, ymm1
    o.check(&base, &[0xc5, 0xfc, 0x5b, 0xc1]); // vcvtdq2ps ymm0, ymm1
    o.check(&base, &[0xc4, 0x41, 0x7c, 0x5b, 0xff]); // vcvtdq2ps ymm15, ymm15
    o.check(&base, &[0xc5, 0xfe, 0xe6, 0xc1]); // vcvtdq2pd ymm0, xmm1
    o.check(&fp_case, &[0xc5, 0xfc, 0x5a, 0xc1]); // vcvtps2pd ymm0, xmm1
    o.check(&f64_case, &[0xc5, 0xfd, 0x5a, 0xc1]); // vcvtpd2ps xmm0, ymm1
    o.check(&fp_case, &[0xc5, 0xf2, 0x2a, 0xc0]); // vcvtsi2ss xmm0, xmm1, eax
    o.check(&f64_case, &[0xc5, 0xf3, 0x2a, 0xc0]); // vcvtsi2sd xmm0, xmm1, eax
    o.check(&fp_case, &[0xc5, 0xfa, 0x2d, 0xc1]); // vcvtss2si eax, xmm1
    o.check(&f64_case, &[0xc5, 0xfb, 0x2d, 0xc1]); // vcvtsd2si eax, xmm1
    o.check(&fp_case, &[0xc5, 0xfa, 0x2c, 0xc1]); // vcvttss2si eax, xmm1
    o.check(&f64_case, &[0xc5, 0xfb, 0x2c, 0xc1]); // vcvttsd2si eax, xmm1
    // MOVBE, AES-NI & PCLMULQDQ
    o.check(&base, &[0x66, 0x0f, 0x38, 0xf0, 0x06]); // movbe ax, [rsi]
    o.check(&base, &[0x0f, 0x38, 0xf0, 0x06]); // movbe eax, [rsi]
    o.check(&base, &[0x48, 0x0f, 0x38, 0xf0, 0x06]); // movbe rax, [rsi]
    o.check(&base, &[0x66, 0x0f, 0x38, 0xf1, 0x07]); // movbe [rdi], ax
    o.check(&base, &[0x0f, 0x38, 0xf1, 0x07]); // movbe [rdi], eax
    o.check(&base, &[0x48, 0x0f, 0x38, 0xf1, 0x07]); // movbe [rdi], rax
    o.check(&base, &[0x66, 0x0f, 0x38, 0xdc, 0xc1]); // aesenc xmm0, xmm1
    o.check(&base, &[0x66, 0x0f, 0x38, 0xdc, 0xc0]); // aesenc xmm0, xmm0 (aliased)
    o.check(&base, &[0x66, 0x0f, 0x38, 0xdd, 0xc1]); // aesenclast xmm0, xmm1
    o.check(&base, &[0x66, 0x0f, 0x38, 0xde, 0xc1]); // aesdec xmm0, xmm1
    o.check(&base, &[0x66, 0x0f, 0x38, 0xdf, 0xc1]); // aesdeclast xmm0, xmm1
    o.check(&base, &[0x66, 0x0f, 0x38, 0xdb, 0xc1]); // aesimc xmm0, xmm1
    o.check(&base, &[0x66, 0x0f, 0x3a, 0xdf, 0xc1, 0x01]); // aeskeygenassist xmm0, xmm1, 1
    o.check(&base, &[0x66, 0x0f, 0x3a, 0xdf, 0xc1, 0x36]); // aeskeygenassist xmm0, xmm1, 0x36
    o.check(&base, &[0x66, 0x0f, 0x3a, 0x44, 0xc1, 0x00]); // pclmulqdq xmm0, xmm1, 0x00
    o.check(&base, &[0x66, 0x0f, 0x3a, 0x44, 0xc1, 0x01]); // pclmulqdq xmm0, xmm1, 0x01
    o.check(&base, &[0x66, 0x0f, 0x3a, 0x44, 0xc1, 0x10]); // pclmulqdq xmm0, xmm1, 0x10
    o.check(&base, &[0x66, 0x0f, 0x3a, 0x44, 0xc1, 0x11]); // pclmulqdq xmm0, xmm1, 0x11
    o.check(&base, &[0x66, 0x45, 0x0f, 0x38, 0xdc, 0xf7]); // aesenc xmm14, xmm15 (spilled)
    // Fused AES round chains (PXOR + AESENC* + AESENCLAST, PXOR + AESDEC* + AESDECLAST)
    o.check(
        &base,
        &[
            0x66, 0x0f, 0xef, 0xc1, // pxor xmm0, xmm1
            0x66, 0x0f, 0x38, 0xdc, 0xc2, // aesenc xmm0, xmm2
            0x66, 0x0f, 0x38, 0xdc, 0xc3, // aesenc xmm0, xmm3
            0x66, 0x0f, 0x38, 0xdd, 0xc4, // aesenclast xmm0, xmm4
        ],
    );
    o.check(
        &base,
        &[
            0x66, 0x0f, 0xef, 0xc1, // pxor xmm0, xmm1
            0x66, 0x0f, 0x38, 0xde, 0xc2, // aesdec xmm0, xmm2
            0x66, 0x0f, 0x38, 0xde, 0xc3, // aesdec xmm0, xmm3
            0x66, 0x0f, 0x38, 0xdf, 0xc4, // aesdeclast xmm0, xmm4
        ],
    );
    // Packed FP <-> int/double conversions & spilled XMM14/15 unpack/shufps
    o.check(&fp_case, &[0xf3, 0x0f, 0x5b, 0xc1]); // cvttps2dq xmm0, xmm1
    o.check(&fp_case, &[0x66, 0x0f, 0x5b, 0xc1]); // cvtps2dq xmm0, xmm1
    o.check(&fp_case, &[0x0f, 0x5a, 0xc1]); // cvtps2pd xmm0, xmm1
    o.check(&f64_case, &[0x66, 0x0f, 0x5a, 0xc1]); // cvtpd2ps xmm0, xmm1
    o.check(&base, &[0x66, 0x45, 0x0f, 0x62, 0xf5]); // punpckldq xmm14, xmm13
    o.check(&base, &[0x66, 0x45, 0x0f, 0x6c, 0xf4]); // punpcklqdq xmm14, xmm12
    o.check(&fp_case, &[0x45, 0x0f, 0xc6, 0xf7, 0x23]); // shufps xmm14, xmm15, 0x23
    // SSE4.2 PCMPESTRI / PCMPESTRM / PCMPISTRI / PCMPISTRM across all 4 agg modes & polarities
    let to_xmm = |b: &[u8; 16]| {
        [
            u64::from_le_bytes(b[..8].try_into().unwrap()),
            u64::from_le_bytes(b[8..].try_into().unwrap()),
        ]
    };
    let mut str_case = base.clone();
    str_case.state.xmm[0] = to_xmm(b"aeiou\0\0\0\0\0\0\0\0\0\0\0");
    str_case.state.xmm[1] = to_xmm(b"hello world!\0xyz");
    str_case.state.xmm[2] = to_xmm(b"azAZ09\0\0\0\0\0\0\0\0\0\0");
    str_case.state.xmm[3] = to_xmm(b"wor\0\0\0\0\0\0\0\0\0\0\0\0\0");
    str_case.state.gpr[0] = 5; // eax = len_a
    str_case.state.gpr[2] = 12; // edx = len_b
    for imm in [0x00u8, 0x01, 0x08, 0x0c, 0x10, 0x18, 0x30, 0x38, 0x40, 0x48, 0x70] {
        o.check(&str_case, &[0x66, 0x0f, 0x3a, 0x61, 0xc1, imm]); // pcmpestri xmm0, xmm1, imm
        o.check(&str_case, &[0x66, 0x0f, 0x3a, 0x60, 0xc1, imm]); // pcmpestrm xmm0, xmm1, imm
        o.check(&str_case, &[0x66, 0x0f, 0x3a, 0x63, 0xc1, imm]); // pcmpistri xmm0, xmm1, imm
        o.check(&str_case, &[0x66, 0x0f, 0x3a, 0x62, 0xc1, imm]); // pcmpistrm xmm0, xmm1, imm
    }
    // Ranges (agg=1) and EqualOrdered (agg=3) explicit + implicit
    for imm in [0x04u8, 0x05, 0x14, 0x34, 0x44] {
        o.check(&str_case, &[0x66, 0x0f, 0x3a, 0x61, 0xd1, imm]); // pcmpestri xmm2, xmm1, imm (ranges)
        o.check(&str_case, &[0x66, 0x0f, 0x3a, 0x63, 0xd1, imm]); // pcmpistri xmm2, xmm1, imm (ranges)
    }
    for imm in [0x0cu8, 0x0d, 0x1c, 0x3c, 0x4c] {
        o.check(&str_case, &[0x66, 0x0f, 0x3a, 0x61, 0xd9, imm]); // pcmpestri xmm3, xmm1, imm (ordered)
        o.check(&str_case, &[0x66, 0x0f, 0x3a, 0x63, 0xd9, imm]); // pcmpistri xmm3, xmm1, imm (ordered)
    }
    // Back-edge FP/SIMD loop exercising fast_fp, xmm14, shufps broadcast & movaps+shufps fusion
    let mut fp_loop = fp_case.clone();
    fp_loop.state.gpr[1] = 4; // rcx = 4
    o.check(
        &fp_loop,
        &[
            0x0f, 0x28, 0xf1, // movaps xmm6, xmm1
            0x0f, 0xc6, 0xf6, 0x55, // shufps xmm6, xmm6, 0x55 (broadcast lane 1)
            0x44, 0x0f, 0x59, 0xf6, // mulps xmm14, xmm6
            0x44, 0x0f, 0x58, 0xf2, // addps xmm14, xmm2
            0xf3, 0x0f, 0x58, 0xc6, // addss xmm0, xmm6
            0xf3, 0x0f, 0x59, 0xc1, // mulss xmm0, xmm1
            0x48, 0xff, 0xc9, // dec rcx
            0x75, 0xe4, // jnz -28
        ],
    );
    // 3-operand AVX2+FMA3 memory sequence verifying EA cache invalidation across op2 memory ops
    let mut avx_ea = fp_case.clone();
    avx_ea.state.gpr[1] = avx_ea.state.gpr[7]; // rcx = rdi (dest)
    avx_ea.state.gpr[2] = avx_ea.state.gpr[6]; // rdx = rsi (src)
    avx_ea.state.gpr[9] = 0; // r9 = 0
    o.check(
        &avx_ea,
        &[
            0xc4, 0xa1, 0x7c, 0x29, 0x54, 0x89, 0x20, // vmovaps [rcx+r9*4+0x20], ymm2
            0xc4, 0xa2, 0x65, 0xb8, 0x4c, 0x8a, 0x40, // vfmadd231ps ymm1, ymm3, [rdx+r9*4+0x40]
            0xc4, 0xa1, 0x7c, 0x29, 0x4c, 0x89, 0x40, // vmovaps [rcx+r9*4+0x40], ymm1
        ],
    );
    // x87: fld m64fp, fadd m64fp, fmul, fsub, fdiv, fsqrt, fchs, fabs, fcomip, fstp m64fp, fnstenv/fldenv
    // native::run does not snapshot x87_st/fpu_sw/fpu_tw, so compare memory + architectural GPR/RFLAGS/CW.
    let mut x87_case = base.clone();
    x87_case.mem[512..520].copy_from_slice(&4.0f64.to_le_bytes());
    x87_case.mem[520..528].copy_from_slice(&5.0f64.to_le_bytes());
    for seq in [
        &[
            0xdd, 0x06, // fld qword [rsi]
            0xdc, 0x46, 0x08, // fadd qword [rsi+8]
            0xd9, 0xfa, // fsqrt
            0xdd, 0x1f, // fstp qword [rdi]
        ][..],
        &[
            0xdd, 0x06, // fld qword [rsi] (4.0)
            0xdc, 0x4e, 0x08, // fmul qword [rsi+8] (20.0)
            0xd9, 0xe0, // fchs (-20.0)
            0xd9, 0xe1, // fabs (20.0)
            0xdc, 0x76, 0x08, // fdiv qword [rsi+8] (4.0)
            0xdd, 0x1f, // fstp qword [rdi]
        ][..],
        &[
            0xdd, 0x06, // fld qword [rsi] (4.0)
            0xdd, 0x46, 0x08, // fld qword [rsi+8] (5.0)
            0xde, 0xc1, // faddp st(1), st(0) -> 9.0
            0xd9, 0xc0, // fld st(0) -> 9.0, 9.0
            0xde, 0xc9, // fmulp st(1), st(0) -> 81.0
            0xd9, 0xfa, // fsqrt -> 9.0
            0xd9, 0xe8, // fld1 -> 1.0, 9.0
            0xd9, 0xc9, // fxch st(1) -> 9.0, 1.0
            0xde, 0xe1, // fsubrp st(1), st(0) -> 9.0 - 1.0 = 8.0
            0xdd, 0x1f, // fstp qword [rdi]
        ][..],
        &[
            0xd9, 0x37, // fnstenv [rdi]
            0xd9, 0x27, // fldenv [rdi]
        ][..],
    ] {
        o.total += 1;
        let (mut want, mem) = native::capture(seq, x87_case.state.clone(), x87_case.mem, true);
        want.exit_kind = x87_case.exit as u32;
        let (mut got, actual) = o.request(&x87_case, seq);
        ignore_empty(&mut got, &want);
        if got != want || mem != actual {
            o.failed += 1;
            eprintln!("x87 mismatch for {seq:02x?}: cw {:x}->{:x}", want.fpu_cw, got.fpu_cw);
        }
    }

    // ---- 6. Wave 2 Complete AVX / AVX2 / FMA3 / VEX-AES / Maskmov / Gather / XSAVE ----
    // Variable shifts: VPSLLVD/Q, VPSRLVD/Q, VPSRAVD (128 & 256, reg & mem, counts 0..255)
    let mut vshift = base.clone();
    vshift.state.xmm[2] = [0x0000_001f_0000_0005, 0x0000_0020_0000_0000];
    vshift.state.ymm_hi[2] = [0x0000_0040_0000_0007, 0x0000_00ff_0000_0010];
    vshift.mem[512..520].copy_from_slice(&0x0000_003f_0000_0003u64.to_le_bytes());
    vshift.mem[520..528].copy_from_slice(&0x0000_0040_0000_0021u64.to_le_bytes());
    vshift.mem[528..536].copy_from_slice(&0x0000_0000_0000_001fu64.to_le_bytes());
    vshift.mem[536..544].copy_from_slice(&0x0000_0080_0000_0009u64.to_le_bytes());
    for &(w, op) in &[(0u8, 0x47u8), (0x80, 0x47), (0, 0x45), (0x80, 0x45), (0, 0x46)] {
        for l in [0u8, 4] {
            o.check(&vshift, &[0xc4, 0xe2, w | 0x71 | l, op, 0xc2]); // reg
            o.check(&vshift, &[0xc4, 0xe2, w | 0x71 | l, op, 0x06]); // [rsi]
        }
    }
    // Reg/mem-count vector shifts: VPSLLW/D/Q, VPSRLW/D/Q, VPSRAW/D (128 & 256)
    for cnt in [0u64, 5, 16, 32, 64, 1u64 << 40] {
        let mut t = base.clone();
        t.state.xmm[2] = [cnt, 0xdead_beef_cafe_babe];
        t.mem[512..520].copy_from_slice(&cnt.to_le_bytes());
        t.mem[520..528].copy_from_slice(&0u64.to_le_bytes());
        for op in [0xf1u8, 0xf2, 0xf3, 0xd1, 0xd2, 0xd3, 0xe1, 0xe2] {
            for l in [0u8, 4] {
                o.check(&t, &[0xc5, 0xf1 | l, op, 0xc2]);
                o.check(&t, &[0xc5, 0xf1 | l, op, 0x06]);
            }
        }
    }
    // Byte shifts: VPSLLDQ, VPSRLDQ (128 & 256)
    for imm in [0u8, 3, 15, 16, 20] {
        for l in [0u8, 4] {
            o.check(&base, &[0xc5, 0xf9 | l, 0x73, 0xf9, imm]); // vpslldq xmm0/ymm0, xmm1/ymm1, imm
            o.check(&base, &[0xc5, 0xf9 | l, 0x73, 0xd9, imm]); // vpsrldq xmm0/ymm0, xmm1/ymm1, imm
        }
    }
    // Cross-lane & in-lane permutes: VPERMD, VPERMPS, VPERMILPS/PD (imm & var), VPERM2I128/F128, VEXTRACTI128, VINSERTI128
    o.check(&base, &[0xc4, 0xe2, 0x75, 0x36, 0xc2]); // vpermd ymm0, ymm1, ymm2
    o.check(&base, &[0xc4, 0xe2, 0x75, 0x36, 0x06]); // vpermd ymm0, ymm1, [rsi]
    o.check(&base, &[0xc4, 0x42, 0x15, 0x36, 0xe6]); // vpermd ymm12, ymm13, ymm14 (v12/v13 aliasing!)
    o.check(&fp_case, &[0xc4, 0xe2, 0x75, 0x16, 0xc2]); // vpermps ymm0, ymm1, ymm2
    o.check(&fp_case, &[0xc4, 0x62, 0x15, 0x16, 0x26]); // vpermps ymm12, ymm13, [rsi]
    for l in [0u8, 4] {
        o.check(&fp_case, &[0xc4, 0xe3, 0x79 | l, 0x04, 0xc1, 0x93]); // vpermilps imm
        o.check(&f64_case, &[0xc4, 0xe3, 0x79 | l, 0x05, 0xc1, 0x05]); // vpermilpd imm
        o.check(&fp_case, &[0xc4, 0xe2, 0x71 | l, 0x0c, 0xc2]); // vpermilps var
        o.check(&f64_case, &[0xc4, 0xe2, 0x71 | l, 0x0d, 0xc2]); // vpermilpd var
    }
    for imm in [0x01u8, 0x20, 0x31, 0x80, 0x08] {
        o.check(&base, &[0xc4, 0xe3, 0x75, 0x46, 0xc2, imm]); // vperm2i128
        o.check(&fp_case, &[0xc4, 0xe3, 0x75, 0x06, 0xc2, imm]); // vperm2f128
    }
    for imm in [0u8, 1] {
        o.check(&base, &[0xc4, 0xe3, 0x7d, 0x39, 0xc8, imm]); // vextracti128 xmm0, ymm1, imm
        o.check(&base, &[0xc4, 0xe3, 0x7d, 0x39, 0x0f, imm]); // vextracti128 [rdi], ymm1, imm
        o.check(&base, &[0xc4, 0xe3, 0x75, 0x38, 0xc2, imm]); // vinserti128 ymm0, ymm1, xmm2, imm
        o.check(&base, &[0xc4, 0xe3, 0x75, 0x38, 0x06, imm]); // vinserti128 ymm0, ymm1, [rsi], imm
    }
    // VPALIGNR (128 & 256)
    for imm in [0u8, 5, 15, 16, 20, 33] {
        for l in [0u8, 4] {
            o.check(&base, &[0xc4, 0xe3, 0x71 | l, 0x0f, 0xc2, imm]);
        }
    }
    // VEX Blends (128 & 256, imm & var)
    for l in [0u8, 4] {
        o.check(&base, &[0xc4, 0xe3, 0x71 | l, 0x0e, 0xc2, 0xa5]); // vpblendw
        o.check(&base, &[0xc4, 0xe3, 0x71 | l, 0x02, 0xc2, 0x5a]); // vpblendd
        o.check(&fp_case, &[0xc4, 0xe3, 0x71 | l, 0x0c, 0xc2, 0x95]); // vblendps
        o.check(&f64_case, &[0xc4, 0xe3, 0x71 | l, 0x0d, 0xc2, 0x0a]); // vblendpd
        o.check(&base, &[0xc4, 0xe3, 0x71 | l, 0x4c, 0xc2, 0x30]); // vpblendvb ymm0,ymm1,ymm2,ymm3
        o.check(&fp_case, &[0xc4, 0xe3, 0x71 | l, 0x4a, 0xc2, 0x30]); // vblendvps
        o.check(&f64_case, &[0xc4, 0xe3, 0x71 | l, 0x4b, 0xc2, 0x30]); // vblendvpd
    }
    // VPMOVSX* & VPMOVZX* (all 12 ops, 128 & 256, reg & mem)
    for op in [0x20u8, 0x21, 0x22, 0x23, 0x24, 0x25, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35] {
        for l in [0u8, 4] {
            o.check(&base, &[0xc4, 0xe2, 0x79 | l, op, 0xc1]);
            o.check(&base, &[0xc4, 0xe2, 0x79 | l, op, 0x06]);
        }
    }
    // VCMPPS/PD/SS/SD across ALL 32 predicates (with finite + NaN lanes)
    let mut vcmp_f32 = fp_case.clone();
    vcmp_f32.state.xmm[1] = [1.5f32.to_bits() as u64 | ((f32::NAN.to_bits() as u64) << 32), (-2.0f32).to_bits() as u64 | ((3.0f32.to_bits() as u64) << 32)];
    vcmp_f32.state.xmm[2] = [1.5f32.to_bits() as u64 | ((1.0f32.to_bits() as u64) << 32), 2.0f32.to_bits() as u64 | ((1.0f32.to_bits() as u64) << 32)];
    let mut vcmp_f64 = f64_case.clone();
    vcmp_f64.state.xmm[1] = [1.5f64.to_bits(), f64::NAN.to_bits()];
    vcmp_f64.state.xmm[2] = [1.5f64.to_bits(), 1.0f64.to_bits()];
    for pred in 0u8..32 {
        o.check(&vcmp_f32, &[0xc5, 0xf0, 0xc2, 0xc2, pred]); // vcmpps xmm0, xmm1, xmm2, pred
        o.check(&vcmp_f32, &[0xc5, 0xf4, 0xc2, 0xc2, pred]); // vcmpps ymm0, ymm1, ymm2, pred
        o.check(&vcmp_f64, &[0xc5, 0xf1, 0xc2, 0xc2, pred]); // vcmppd xmm0, xmm1, xmm2, pred
        o.check(&vcmp_f64, &[0xc5, 0xf5, 0xc2, 0xc2, pred]); // vcmppd ymm0, ymm1, ymm2, pred
        o.check(&vcmp_f32, &[0xc5, 0xf2, 0xc2, 0xc2, pred]); // vcmpss xmm0, xmm1, xmm2, pred
        o.check(&vcmp_f64, &[0xc5, 0xf3, 0xc2, 0xc2, pred]); // vcmpsd xmm0, xmm1, xmm2, pred
    }
    // VUCOMISS/SD, VCOMISS/SD (ordered + equal + NaN)
    for val in [0.0f64, 2.5, -3.0, f64::NAN] {
        let mut t = f64_case.clone();
        t.state.xmm[0][0] = val.to_bits();
        o.check(&t, &[0xc5, 0xf9, 0x2e, 0xc1]); // vucomisd xmm0, xmm1
        o.check(&t, &[0xc5, 0xf9, 0x2f, 0xc1]); // vcomisd xmm0, xmm1
        let mut tf = fp_case.clone();
        tf.state.xmm[0][0] = (val as f32).to_bits() as u64;
        o.check(&tf, &[0xc5, 0xf8, 0x2e, 0xc1]); // vucomiss xmm0, xmm1
        o.check(&tf, &[0xc5, 0xf8, 0x2f, 0xc1]); // vcomiss xmm0, xmm1
    }
    // VPTEST, VTESTPS, VTESTPD (128 & 256, all 4 ZF/CF combinations)
    for (a_lo, a_hi, b_lo, b_hi) in [
        ([0u64, 0], [0u64, 0], [0u64, 0], [0u64, 0]),
        ([0x8000_0000_8000_0000, 0], [0, 0], [0x8000_0000_0000_0000, 0], [0, 0]),
        ([0, 0x8000_0000_0000_0000], [0x8000_0000_0000_0000, 0], [0, 0], [0x8000_0000_0000_0000, 0]),
        ([0x8000_0000_0000_0000, 0], [0, 0], [0, 0x8000_0000_0000_0000], [0x8000_0000_0000_0000, 0]),
    ] {
        let mut t = base.clone();
        t.state.xmm[0] = a_lo;
        t.state.ymm_hi[0] = a_hi;
        t.state.xmm[1] = b_lo;
        t.state.ymm_hi[1] = b_hi;
        for op in [0x17u8, 0x0e, 0x0f] {
            for l in [0u8, 4] {
                o.check(&t, &[0xc4, 0xe2, 0x79 | l, op, 0xc1]);
            }
        }
    }
    // VEX Integer SIMD: VPABS*, VPSIGN*, VPADD*S*, VPSUB*S*, VPMULH*, VPMULHRSW, VPMULDQ, VPMADDUBSW, VPACKUSDW, VPHADD*, VPHSUB*
    let mut edge_int = base.clone();
    edge_int.state.xmm[1] = [0x8000_7fff_8000_ffff, 0x8080_007f_ffff_0001];
    edge_int.state.xmm[2] = [0x8000_8000_7fff_8001, 0xff80_7f80_0000_8000];
    edge_int.state.ymm_hi[1] = edge_int.state.xmm[2];
    edge_int.state.ymm_hi[2] = edge_int.state.xmm[1];
    for l in [0u8, 4] {
        for op in [0x1cu8, 0x1d, 0x1e] {
            o.check(&edge_int, &[0xc4, 0xe2, 0x79 | l, op, 0xc1]); // vpabsb/w/d
        }
        for op in [0x08u8, 0x09, 0x0a, 0x0b, 0x28, 0x04, 0x2b, 0x01, 0x02, 0x03, 0x05, 0x06, 0x07] {
            o.check(&edge_int, &[0xc4, 0xe2, 0x71 | l, op, 0xc2]); // vpsign*, vpmulhrsw, vpmuldq, vpmaddubsw, vpackusdw, vphadd*, vphsub*
        }
        for op in [0xecu8, 0xed, 0xdc, 0xdd, 0xe8, 0xe9, 0xd8, 0xd9, 0xe5, 0xe4] {
            o.check(&edge_int, &[0xc5, 0xf1 | l, op, 0xc2]); // vpadd*s*, vpsub*s*, vpmulhw, vpmulhuw
        }
    }
    // VEX FP SIMD: VHADD*, VHSUB*, VADDSUB*, VDPPS/PD, VROUND*, VCVT*2DQ, VFMADDSUB*/VFMSUBADD*, VSTMXCSR/VLDMXCSR
    for l in [0u8, 4] {
        o.check(&fp_case, &[0xc5, 0xf3 | l, 0x7c, 0xc2]); // vhaddps
        o.check(&f64_case, &[0xc5, 0xf1 | l, 0x7c, 0xc2]); // vhaddpd
        o.check(&fp_case, &[0xc5, 0xf3 | l, 0x7d, 0xc2]); // vhsubps
        o.check(&f64_case, &[0xc5, 0xf1 | l, 0x7d, 0xc2]); // vhsubpd
        o.check(&fp_case, &[0xc5, 0xf3 | l, 0xd0, 0xc2]); // vaddsubps
        o.check(&f64_case, &[0xc5, 0xf1 | l, 0xd0, 0xc2]); // vaddsubpd
        for imm in [0x71u8, 0xf3, 0xff] {
            o.check(&fp_case, &[0xc4, 0xe3, 0x71 | l, 0x40, 0xc2, imm]); // vdpps
        }
        for mode in [0u8, 1, 2, 3, 8] {
            o.check(&fp_case, &[0xc4, 0xe3, 0x79 | l, 0x08, 0xc1, mode]); // vroundps
            o.check(&f64_case, &[0xc4, 0xe3, 0x79 | l, 0x09, 0xc1, mode]); // vroundpd
        }
        // VCVTTPS2DQ, VCVTPS2DQ, VCVTTPD2DQ, VCVTPD2DQ (with overflow & NaN!)
        o.check(&vcmp_f32, &[0xc5, 0xfa | l, 0x5b, 0xc1]); // vcvttps2dq
        o.check(&vcmp_f32, &[0xc5, 0xf9 | l, 0x5b, 0xc1]); // vcvtps2dq
        o.check(&vcmp_f64, &[0xc5, 0xf9 | l, 0xe6, 0xc1]); // vcvttpd2dq
        o.check(&vcmp_f64, &[0xc5, 0xfb | l, 0xe6, 0xc1]); // vcvtpd2dq
        for op in [0x96u8, 0xa6, 0xb6, 0x97, 0xa7, 0xb7] {
            o.check(&fp_case, &[0xc4, 0xe2, 0x71 | l, op, 0xc2]); // vfmaddsub/vfmsubadd ps
            o.check(&f64_case, &[0xc4, 0xe2, 0xf1 | l, op, 0xc2]); // vfmaddsub/vfmsubadd pd
        }
    }
    o.check(&f64_case, &[0xc4, 0xe3, 0x71, 0x41, 0xc2, 0x33]); // vdppd
    o.check(&fp_case, &[0xc4, 0xe3, 0x71, 0x0a, 0xc2, 0x02]); // vroundss
    o.check(&f64_case, &[0xc4, 0xe3, 0x71, 0x0b, 0xc2, 0x01]); // vroundsd
    {
        let mut mx = base.clone();
        mx.mem[512..516].copy_from_slice(&0x5f80u32.to_le_bytes());
        o.check(&mx, &[0xc5, 0xf8, 0xae, 0x16, 0xc5, 0xf8, 0xae, 0x1f]); // vldmxcsr [rsi]; vstmxcsr [rdi]
    }
    // VEX Extract/Insert + NT loads/stores
    o.check(&base, &[0xc4, 0xe3, 0x79, 0x14, 0xc8, 0x05]); // vpextrb eax, xmm1, 5
    o.check(&base, &[0xc5, 0xf9, 0xc5, 0xc1, 0x03]); // vpextrw eax, xmm1, 3
    o.check(&base, &[0xc4, 0xe3, 0x79, 0x16, 0xc8, 0x02]); // vpextrd eax, xmm1, 2
    o.check(&base, &[0xc4, 0xe3, 0xf9, 0x16, 0xc8, 0x01]); // vpextrq rax, xmm1, 1
    o.check(&base, &[0xc4, 0xe3, 0x79, 0x17, 0xc8, 0x02]); // vextractps eax, xmm1, 2
    o.check(&base, &[0xc4, 0xe3, 0x71, 0x20, 0xc0, 0x05]); // vpinsrb xmm0, xmm1, eax, 5
    o.check(&base, &[0xc5, 0xf1, 0xc4, 0xc0, 0x03]); // vpinsrw xmm0, xmm1, eax, 3
    o.check(&base, &[0xc4, 0xe3, 0x71, 0x22, 0xc0, 0x02]); // vpinsrd xmm0, xmm1, eax, 2
    o.check(&base, &[0xc4, 0xe3, 0xf1, 0x22, 0xc0, 0x01]); // vpinsrq xmm0, xmm1, rax, 1
    o.check(&fp_case, &[0xc4, 0xe3, 0x71, 0x21, 0xc2, 0x95]); // vinsertps xmm0, xmm1, xmm2, 0x95
    for l in [0u8, 4] {
        o.check(&base, &[0xc5, 0xf9 | l, 0xe7, 0x0f]); // vmovntdq [rdi], xmm1/ymm1
        o.check(&base, &[0xc4, 0xe2, 0x79 | l, 0x2a, 0x06]); // vmovntdqa xmm0/ymm0, [rsi]
        o.check(&fp_case, &[0xc5, 0xf8 | l, 0x2b, 0x0f]); // vmovntps [rdi], xmm1/ymm1
        o.check(&f64_case, &[0xc5, 0xf9 | l, 0x2b, 0x0f]); // vmovntpd [rdi], xmm1/ymm1
    }
    // VEX AES-NI & VPCLMULQDQ
    for op in [0xdcu8, 0xdd, 0xde, 0xdf] {
        o.check(&base, &[0xc4, 0xe2, 0x71, op, 0xc2]); // vaesenc/enclast/dec/declast xmm0,xmm1,xmm2
    }
    o.check(&base, &[0xc4, 0xe2, 0x79, 0xdb, 0xc1]); // vaesimc xmm0, xmm1
    o.check(&base, &[0xc4, 0xe3, 0x79, 0xdf, 0xc1, 0x1b]); // vaeskeygenassist xmm0, xmm1, 0x1b
    for imm in [0x00u8, 0x01, 0x10, 0x11] {
        o.check(&base, &[0xc4, 0xe3, 0x71, 0x44, 0xc2, imm]); // vpclmulqdq xmm0, xmm1, xmm2, imm
    }
    // VEX Masked Loads & Stores (128 & 256, mixed active/inactive lanes)
    let mut mcase = base.clone();
    mcase.state.xmm[1] = [0x8000_0000_0000_0000, 0x0000_0000_8000_0000];
    mcase.state.ymm_hi[1] = [0x8000_0000_8000_0000, 0x0000_0000_0000_0000];
    for l in [0u8, 4] {
        for op in [0x2cu8, 0x2d, 0x8c] {
            o.check(&mcase, &[0xc4, 0xe2, 0x71 | l, op, 0x06]); // vmaskmovps/pd, vpmaskmovd load
        }
        o.check(&mcase, &[0xc4, 0xe2, 0xf1 | l, 0x8c, 0x06]); // vpmaskmovq load
        for op in [0x2eu8, 0x2f, 0x8e] {
            o.check(&mcase, &[0xc4, 0xe2, 0x71 | l, op, 0x17]); // store [rdi], ymm1, ymm2
        }
        o.check(&mcase, &[0xc4, 0xe2, 0xf1 | l, 0x8e, 0x17]); // vpmaskmovq store
    }
    // VEX Gathers: VPGATHERDD/DQ/QD/QQ & VGATHERDPS/DPD/QPS/QPD (128 & 256, positive + negative indices)
    let mut gcase = base.clone();
    gcase.state.gpr[RSI] = DATA + 1024;
    // Indices (signed dwords / qwords in [-32, +32]) in ymm1, mask in ymm2, dest in ymm0
    gcase.state.xmm[1] = [0x0000_0004_ffff_fffc, 0x0000_0008_0000_0000];
    gcase.state.ymm_hi[1] = [0xffff_fff8_0000_0010, 0x0000_0002_ffff_fffe];
    gcase.state.xmm[2] = [0x8000_0000_0000_0000, 0x8000_0000_8000_0000];
    gcase.state.ymm_hi[2] = [0x0000_0000_8000_0000, 0x8000_0000_0000_0000];
    // For Q-index gathers (dq/qq/qps/qpd), use small signed 64-bit indices in ymm3
    gcase.state.xmm[3] = [4u64, (-4i64) as u64];
    gcase.state.ymm_hi[3] = [12u64, (-8i64) as u64];
    // SIB: [rsi + xmm1/ymm1 * 4] => mod=00, rm=100 (SIB), SIB = scale(10)<<6 | idx(001)<<3 | base(110) = 0x8e
    // SIB: [rsi + xmm3/ymm3 * 4] => SIB = 0x9e
    for l in [0u8, 4] {
        // vvvv = !2 = 0xd => 0_1101_L_01 = 0x69|l (W=0) or 0xe9|l (W=1)
        o.check(&gcase, &[0xc4, 0xe2, 0x69 | l, 0x90, 0x04, 0x8e]); // vpgatherdd ymm0, [rsi+ymm1*4], ymm2
        o.check(&gcase, &[0xc4, 0xe2, 0xe9 | l, 0x90, 0x04, 0x8e]); // vpgatherdq ymm0, [rsi+xmm1*4], ymm2
        o.check(&gcase, &[0xc4, 0xe2, 0x69 | l, 0x91, 0x04, 0x9e]); // vpgatherqd xmm0, [rsi+ymm3*4], xmm2
        o.check(&gcase, &[0xc4, 0xe2, 0xe9 | l, 0x91, 0x04, 0x9e]); // vpgatherqq ymm0, [rsi+ymm3*4], ymm2
        o.check(&gcase, &[0xc4, 0xe2, 0x69 | l, 0x92, 0x04, 0x8e]); // vgatherdps
        o.check(&gcase, &[0xc4, 0xe2, 0xe9 | l, 0x92, 0x04, 0x8e]); // vgatherdpd
        o.check(&gcase, &[0xc4, 0xe2, 0x69 | l, 0x93, 0x04, 0x9e]); // vgatherqps
        o.check(&gcase, &[0xc4, 0xe2, 0xe9 | l, 0x93, 0x04, 0x9e]); // vgatherqpd
    }
    // FXSAVE/FXRSTOR & XSAVE/XSAVEOPT/XSAVEC/XRSTOR round-trips (save -> vzeroall -> restore -> zero scratch)
    let mut xs = base.clone();
    xs.state.gpr[RAX] = 7;
    xs.state.gpr[RDX] = 0;
    // Zero the 64-byte XSAVE header [rdi+512..rdi+576] as required by x86 before XSAVE/XSAVEOPT.
    xs.mem[1536 + 512..1536 + 576].fill(0);
    // Clear scratch [rdi..rdi+832] after restore so native x87 FIP/FDP/MXCSR_MASK bytes don't pollute mem cmp.
    let zero_buf: &[u8] = &[
        0x31, 0xc0, // xor eax, eax
        0xb9, 104, 0, 0, 0, // mov ecx, 104 (832 / 8)
        0xf3, 0x48, 0xab, // rep stosq
    ];
    for &(save_seq, rstor_seq, mask) in &[
        (&[0x0f, 0xae, 0x07][..], &[0x0f, 0xae, 0x0f][..], 7u64), // fxsave [rdi] -> fxrstor [rdi]
        (&[0x0f, 0xae, 0x27][..], &[0x0f, 0xae, 0x2f][..], 7u64), // xsave [rdi] -> xrstor [rdi] (full AVX)
        (&[0x0f, 0xae, 0x27][..], &[0x0f, 0xae, 0x2f][..], 2u64), // xsave (SSE only) -> xrstor (must zero ymm_hi!)
        (&[0x0f, 0xae, 0x37][..], &[0x0f, 0xae, 0x2f][..], 7u64), // xsaveopt [rdi] -> xrstor [rdi]
        (&[0x0f, 0xc7, 0x27][..], &[0x0f, 0xae, 0x2f][..], 7u64), // xsavec [rdi] -> xrstor [rdi] (compacted!)
        (&[0x0f, 0xc7, 0x27][..], &[0x0f, 0xae, 0x2f][..], 6u64), // xsavec (SSE+AVX) -> xrstor (compacted!)
    ] {
        let mut t = xs.clone();
        t.state.gpr[RAX] = mask;
        let mut seq = Vec::new();
        seq.extend_from_slice(save_seq);
        seq.extend_from_slice(&[0xc5, 0xfc, 0x77]); // vzeroall
        // Clobber MXCSR too before restoring!
        seq.extend_from_slice(&[0xc5, 0xf8, 0xae, 0x16]); // vldmxcsr [rsi]
        t.mem[512..516].copy_from_slice(&0x5f80u32.to_le_bytes());
        seq.extend_from_slice(rstor_seq);
        seq.extend_from_slice(zero_buf);
        o.check(&t, &seq);
    }

    // XRSTOR with RFBM = 4 (AVX only): must still restore MXCSR and YMM_HI while leaving XMM0..15 intact.
    {
        let mut t = xs.clone();
        t.state.gpr[RAX] = 7;
        t.mem[512..516].copy_from_slice(&0x5f80u32.to_le_bytes());
        let mut seq = Vec::new();
        seq.extend_from_slice(&[0x0f, 0xae, 0x27]); // xsave [rdi] (mask=7)
        seq.extend_from_slice(&[0xc5, 0xfc, 0x77]); // vzeroall
        seq.extend_from_slice(&[0xc5, 0xf8, 0xae, 0x16]); // vldmxcsr [rsi] (0x5f80)
        seq.extend_from_slice(&[0xb8, 4, 0, 0, 0]); // mov eax, 4 (RFBM = bit 2 only!)
        seq.extend_from_slice(&[0x0f, 0xae, 0x2f]); // xrstor [rdi]
        seq.extend_from_slice(zero_buf);
        o.check(&t, &seq);
    }

    // Wave 2 Review Regression Suite: XMM13/YMM13 & XMM12/YMM12 aliasing across ALL avx_ext helpers!
    let mut r13_fp = fp_case.clone();
    r13_fp.state.xmm[13] = r13_fp.state.xmm[1];
    r13_fp.state.ymm_hi[13] = r13_fp.state.ymm_hi[1];
    r13_fp.state.xmm[12] = r13_fp.state.xmm[2];
    r13_fp.state.ymm_hi[12] = r13_fp.state.ymm_hi[2];
    let mut r13_f64 = f64_case.clone();
    r13_f64.state.xmm[13] = r13_f64.state.xmm[1];
    r13_f64.state.ymm_hi[13] = r13_f64.state.ymm_hi[1];
    // 1. VPMASKMOV / VMASKMOV with mask == xmm13/ymm13 (and dst == ymm13)
    let mut r13_mask = mcase.clone();
    r13_mask.state.xmm[13] = mcase.state.xmm[1];
    r13_mask.state.ymm_hi[13] = mcase.state.ymm_hi[1];
    for l in [0u8, 4] {
        o.check(&r13_mask, &[0xc4, 0xe2, 0x11 | l, 0x8c, 0x06]); // vpmaskmovd x/ymm0, x/ymm13, [rsi]
        o.check(&r13_mask, &[0xc4, 0x62, 0x11 | l, 0x8c, 0x2e]); // vpmaskmovd x/ymm13, x/ymm13, [rsi]
        o.check(&r13_mask, &[0xc4, 0xe2, 0x11 | l, 0x2c, 0x06]); // vmaskmovps x/ymm0, x/ymm13, [rsi]
        o.check(&r13_mask, &[0xc4, 0xe2, 0x91 | l, 0x8c, 0x06]); // vpmaskmovq x/ymm0, x/ymm13, [rsi]
    }
    // 2. VROUNDPS/PD/SS/SD with dst == x/ymm13 and/or src1 == xmm13 (report_pe=1, imm=0..3)
    for mode in [0u8, 1, 2, 3] {
        o.check(&r13_fp, &[0xc4, 0x63, 0x79, 0x08, 0xe9, mode]); // vroundps xmm13, xmm1, mode
        o.check(&r13_fp, &[0xc4, 0x63, 0x7d, 0x08, 0xe9, mode]); // vroundps ymm13, ymm1, mode
        o.check(&r13_fp, &[0xc4, 0x43, 0x7d, 0x08, 0xed, mode]); // vroundps ymm13, ymm13, mode
        o.check(&r13_f64, &[0xc4, 0x63, 0x7d, 0x09, 0xe9, mode]); // vroundpd ymm13, ymm1, mode
        o.check(&r13_fp, &[0xc4, 0xe3, 0x11, 0x0a, 0xc2, mode]); // vroundss xmm0, xmm13, xmm2, mode
        o.check(&r13_fp, &[0xc4, 0x63, 0x11, 0x0a, 0xea, mode]); // vroundss xmm13, xmm13, xmm2, mode
        o.check(&r13_f64, &[0xc4, 0xe3, 0x11, 0x0b, 0xc2, mode]); // vroundsd xmm0, xmm13, xmm2, mode
    }
    // 3. VPERMD / VPERMPS with dst == ymm13, op1 == ymm13
    o.check(&base, &[0xc4, 0x62, 0x15, 0x36, 0xea]); // vpermd ymm13, ymm13, ymm2
    o.check(&r13_fp, &[0xc4, 0x62, 0x15, 0x16, 0x2e]); // vpermps ymm13, ymm13, [rsi]
    // 4. VPBLENDVB / VBLENDVPS / VBLENDVPD with dst == x/ymm13, mask == x/ymm13
    for l in [0u8, 4] {
        o.check(&base, &[0xc4, 0x63, 0x71 | l, 0x4c, 0xea, 0xd0]); // vpblendvb x/ymm13, x/ymm1, x/ymm2, x/ymm13
        o.check(&r13_fp, &[0xc4, 0x63, 0x71 | l, 0x4a, 0xea, 0xd0]); // vblendvps x/ymm13, x/ymm1, x/ymm2, x/ymm13
        o.check(&r13_f64, &[0xc4, 0x63, 0x71 | l, 0x4b, 0xea, 0xd0]); // vblendvpd x/ymm13, x/ymm1, x/ymm2, x/ymm13
    }
    // 5. VAES* and VPCLMULQDQ with s1/s2/dst == xmm13
    for op in [0xdcu8, 0xdd, 0xde, 0xdf] {
        o.check(&base, &[0xc4, 0xc2, 0x71, op, 0xc5]); // vaes* xmm0, xmm1, xmm13
        o.check(&base, &[0xc4, 0x42, 0x11, op, 0xed]); // vaes* xmm13, xmm13, xmm13
    }
    for imm in [0x00u8, 0x01, 0x10, 0x11] {
        o.check(&base, &[0xc4, 0xc3, 0x71, 0x44, 0xc5, imm]); // vpclmulqdq xmm0, xmm1, xmm13, imm
        o.check(&base, &[0xc4, 0xe3, 0x11, 0x44, 0xc2, imm]); // vpclmulqdq xmm0, xmm13, xmm2, imm
        o.check(&base, &[0xc4, 0x43, 0x11, 0x44, 0xed, imm]); // vpclmulqdq xmm13, xmm13, xmm13, imm
    }
    // 6. VPTEST / VTESTPS / VTESTPD with op0 == x/ymm13 or op1 == x/ymm13
    for l in [0u8, 4] {
        for op in [0x17u8, 0x0e, 0x0f] {
            o.check(&base, &[0xc4, 0x62, 0x79 | l, op, 0xe9]); // v*test x/ymm13, x/ymm1
            o.check(&base, &[0xc4, 0xc2, 0x79 | l, op, 0xc5]); // v*test x/ymm0, x/ymm13
        }
    }
    // 7. Packed ext (vpackusdw, vpmulh*, vpmulhrsw, vpmuldq, vpmaddubsw, vpsign*, vphaddsw, vphsub*, vhsub*, vaddsub*, vfmaddsub*)
    //    with s1 == x/ymm13, s2 == x/ymm13, and dst == x/ymm13!
    let mut r13_int = edge_int.clone();
    r13_int.state.xmm[13] = edge_int.state.xmm[2];
    r13_int.state.ymm_hi[13] = edge_int.state.ymm_hi[2];
    for l in [0u8, 4] {
        // 0F38 opcodes (s1=13,s2=2 -> 0xc4,0xe2,0x11|l,op,0xc2; s1=1,s2=13 -> 0xc4,0xc2,0x71|l,op,0xc5)
        for op in [0x2bu8, 0x0b, 0x28, 0x04, 0x08, 0x09, 0x0a, 0x03, 0x05, 0x06, 0x07] {
            o.check(&r13_int, &[0xc4, 0xe2, 0x11 | l, op, 0xc2]); // dst=0, s1=13, s2=2
            o.check(&r13_int, &[0xc4, 0xc2, 0x71 | l, op, 0xc5]); // dst=0, s1=1, s2=13
            o.check(&r13_int, &[0xc4, 0x42, 0x11 | l, op, 0xed]); // dst=13, s1=13, s2=13
        }
        // 0F opcodes: vpmulhw (0xe5), vpmulhuw (0xe4), vhsubpd (66 7d), vhsubps (F2 7d), vaddsubpd (66 d0), vaddsubps (F2 d0)
        for op in [0xe5u8, 0xe4] {
            o.check(&r13_int, &[0xc4, 0xe1, 0x11 | l, op, 0xc2]); // dst=0, s1=13, s2=2
            o.check(&r13_int, &[0xc4, 0xc1, 0x71 | l, op, 0xc5]); // dst=0, s1=1, s2=13
        }
        for op in [0x7du8, 0xd0] {
            o.check(&r13_fp, &[0xc4, 0xe1, 0x13 | l, op, 0xc2]);  // vhsubps/vaddsubps dst=0, s1=13, s2=2
            o.check(&r13_fp, &[0xc4, 0xc1, 0x73 | l, op, 0xc5]);  // vhsubps/vaddsubps dst=0, s1=1, s2=13
            o.check(&r13_f64, &[0xc4, 0xe1, 0x11 | l, op, 0xc2]); // vhsubpd/vaddsubpd dst=0, s1=13, s2=2
            o.check(&r13_f64, &[0xc4, 0xc1, 0x71 | l, op, 0xc5]); // vhsubpd/vaddsubpd dst=0, s1=1, s2=13
        }
        // vfmaddsub231ps with dst=13, s1=13, s2=13
        o.check(&r13_fp, &[0xc4, 0x42, 0x11 | l, 0xb6, 0xed]);
        // vdpps with s1=13 / s2=13
        o.check(&r13_fp, &[0xc4, 0xe3, 0x11 | l, 0x40, 0xc2, 0xf3]);
        o.check(&r13_fp, &[0xc4, 0xc3, 0x71 | l, 0x40, 0xc5, 0xf3]);
        // vcvttps2dq / vcvtps2dq with dst=13, src=13
        o.check(&r13_fp, &[0xc4, 0x41, 0x7a | l, 0x5b, 0xed]);
        o.check(&r13_fp, &[0xc4, 0x41, 0x79 | l, 0x5b, 0xed]);
    }
    // 8. Contract trap checks: unaligned VMOVNT* & XRSTOR with non-zero reserved header bytes
    {
        let mut unal16 = base.clone();
        unal16.state.gpr[RSI] += 16; // 16-byte aligned, NOT 32-byte aligned!
        let mut want_trap = unal16.state.clone();
        want_trap.exit_kind = ExitKind::Trap as u32;
        o.contract(&unal16, &[0xc4, 0xe2, 0x7d, 0x2a, 0x06], want_trap.clone()); // vmovntdqa ymm0, [rsi]
        o.contract(&unal16, &[0xc5, 0xfd, 0xe7, 0x0e], want_trap); // vmovntdq [rsi], ymm1
        let mut unal8 = base.clone();
        unal8.state.gpr[RSI] += 8; // 8-byte aligned, NOT 16-byte aligned!
        let mut want_trap8 = unal8.state.clone();
        want_trap8.exit_kind = ExitKind::Trap as u32;
        o.contract(&unal8, &[0xc5, 0xf9, 0xe7, 0x0e], want_trap8); // vmovntdq [rsi], xmm1
        let mut bad_xrstor = xs.clone();
        bad_xrstor.mem[1536 + 0x218] = 1; // non-zero reserved header byte!
        let mut want_xtrap = bad_xrstor.state.clone();
        want_xtrap.exit_kind = ExitKind::Trap as u32;
        o.contract(&bad_xrstor, &[0x0f, 0xae, 0x2f], want_xtrap); // xrstor [rdi]
    }

    // Wave 3 Compatibility Suite: F16C (VCVTPH2PS / VCVTPS2PH), ADX (ADCX / ADOX), and YMM->SSE hi64_zero!
    {
        let mut f16 = base.clone();
        // 8 f16 values: +0.0, -0.0, 1.5 (0x3e00), -2.25 (0xc080), min_subnorm (0x0001),
        // max_subnorm (0x03ff), +inf (0x7c00), qnan (0x7e05)
        let h_lo: u64 = 0x0000 | (0x8000u64 << 16) | (0x3e00u64 << 32) | (0xc080u64 << 48);
        let h_hi: u64 = 0x0001 | (0x03ffu64 << 16) | (0x7c00u64 << 32) | (0x7e05u64 << 48);
        f16.state.xmm[1] = [h_lo, h_hi];
        f16.state.xmm[13] = [h_lo, h_hi];
        f16.mem[0..8].copy_from_slice(&h_lo.to_le_bytes());
        f16.mem[8..16].copy_from_slice(&h_hi.to_le_bytes());
        // vcvtph2ps xmm0, xmm1 / ymm0, xmm1 / ymm13, xmm13 / xmm0, [rsi] / ymm0, [rsi]
        o.check(&f16, &[0xc4, 0xe2, 0x79, 0x13, 0xc1]);
        o.check(&f16, &[0xc4, 0xe2, 0x7d, 0x13, 0xc1]);
        o.check(&f16, &[0xc4, 0x42, 0x7d, 0x13, 0xed]);
        o.check(&f16, &[0xc4, 0xe2, 0x79, 0x13, 0x06]);
        o.check(&f16, &[0xc4, 0xe2, 0x7d, 0x13, 0x06]);

        // vcvtps2ph across all rounding modes (0=RN, 1=RM, 2=RP, 3=RZ, 4=MXCSR) for 128/256 reg/mem & ymm13
        let mut f32_in = base.clone();
        let vals: [f32; 8] = [1.3333334, -1.3333334, 65504.0, 1e-6, -0.0, f32::INFINITY, 100000.0, -3.75];
        for k in 0..4 {
            let b = vals[k].to_bits() as u64;
            let shift = (k & 1) * 32;
            f32_in.state.xmm[1][k / 2] =
                (f32_in.state.xmm[1][k / 2] & !(0xffff_ffffu64 << shift)) | (b << shift);
        }
        for k in 0..4 {
            let b = vals[4 + k].to_bits() as u64;
            let shift = (k & 1) * 32;
            f32_in.state.ymm_hi[1][k / 2] =
                (f32_in.state.ymm_hi[1][k / 2] & !(0xffff_ffffu64 << shift)) | (b << shift);
        }
        f32_in.state.xmm[13] = f32_in.state.xmm[1];
        f32_in.state.ymm_hi[13] = f32_in.state.ymm_hi[1];
        for imm in [0u8, 1, 2, 3, 4] {
            o.check(&f32_in, &[0xc4, 0xe3, 0x79, 0x1d, 0xc8, imm]); // vcvtps2ph xmm0, xmm1, imm
            o.check(&f32_in, &[0xc4, 0xe3, 0x7d, 0x1d, 0xc8, imm]); // vcvtps2ph xmm0, ymm1, imm
            o.check(&f32_in, &[0xc4, 0x43, 0x7d, 0x1d, 0xed, imm]); // vcvtps2ph xmm13, ymm13, imm
            o.check(&f32_in, &[0xc4, 0xe3, 0x79, 0x1d, 0x0f, imm]); // vcvtps2ph [rdi], xmm1, imm
            o.check(&f32_in, &[0xc4, 0xe3, 0x7d, 0x1d, 0x0f, imm]); // vcvtps2ph [rdi], ymm1, imm
        }
    }
    {
        // ADX: ADCX & ADOX (32 & 64-bit, reg & mem, dual carry-chain preserving orthogonal flags)
        for &(a, b, flags) in &[
            (u64::MAX, u64::MAX, 0x202u64),           // CF=0, OF=0 -> carry=1
            (u64::MAX, 0u64, 0x203u64),               // CF=1, OF=0 -> wrap & carry=1
            (u64::MAX, 0u64, 0xa02u64),               // CF=0, OF=1 -> adox wraps, adcx doesn't
            (0xffff_ffffu64, 1u64, 0xa47u64),         // ZF=1,PF=1,CF=1,OF=1
            (0x7fff_ffff_ffff_ffffu64, 1u64, 0x202u64), // signed overflow without unsigned carry (OF stays 0 for adox!)
        ] {
            let mut t = base.clone();
            t.state.gpr[RAX] = a;
            t.state.gpr[RBX] = b;
            t.state.gpr[RCX] = a;
            t.state.rflags = flags;
            t.mem[0..8].copy_from_slice(&b.to_le_bytes());
            // Single instructions: 32 & 64-bit reg & mem + self-add
            o.check(&t, &[0x66, 0x0f, 0x38, 0xf6, 0xc3]);       // adcx eax, ebx
            o.check(&t, &[0x66, 0x48, 0x0f, 0x38, 0xf6, 0xc3]); // adcx rax, rbx
            o.check(&t, &[0x66, 0x48, 0x0f, 0x38, 0xf6, 0x06]); // adcx rax, [rsi]
            o.check(&t, &[0x66, 0x0f, 0x38, 0xf6, 0x06]);       // adcx eax, [rsi]
            o.check(&t, &[0x66, 0x48, 0x0f, 0x38, 0xf6, 0xc0]); // adcx rax, rax
            o.check(&t, &[0xf3, 0x0f, 0x38, 0xf6, 0xc3]);       // adox eax, ebx
            o.check(&t, &[0xf3, 0x48, 0x0f, 0x38, 0xf6, 0xc3]); // adox rax, rbx
            o.check(&t, &[0xf3, 0x48, 0x0f, 0x38, 0xf6, 0x06]); // adox rax, [rsi]
            o.check(&t, &[0xf3, 0x0f, 0x38, 0xf6, 0x06]);       // adox eax, [rsi]
            o.check(&t, &[0xf3, 0x48, 0x0f, 0x38, 0xf6, 0xc0]); // adox rax, rax
            // Interleaved lazy producer + dual carry chain (add -> adcx -> adox -> adcx -> adox)
            o.check(
                &t,
                &[
                    0x48, 0x01, 0xd9,                         // add rcx, rbx (lazy flags!)
                    0x66, 0x48, 0x0f, 0x38, 0xf6, 0xc3,       // adcx rax, rbx
                    0xf3, 0x48, 0x0f, 0x38, 0xf6, 0xcb,       // adox rcx, rbx
                    0x66, 0x48, 0x0f, 0x38, 0xf6, 0x06,       // adcx rax, [rsi]
                    0xf3, 0x48, 0x0f, 0x38, 0xf6, 0x0e,       // adox rcx, [rsi]
                ],
            );
        }
    }
    // Mixed SSE->YMM->SSE `update_xmm_hi_zero` regression:
    // xorps xmm0, xmm0; vaddps ymm0, ymm1, ymm2; addsd xmm0, xmm3
    o.check(
        &fp_case,
        &[
            0x0f, 0x57, 0xc0,             // xorps xmm0, xmm0
            0xc5, 0xf4, 0x58, 0xc2,       // vaddps ymm0, ymm1, ymm2
            0xf2, 0x0f, 0x58, 0xc3,       // addsd xmm0, xmm3
        ],
    );

    // Wave 3 Independent Review Regressions:
    // 1. vroundps xmm0/ymm0, xmm13/ymm13, 0 on exact integers (MXCSR.PE must stay 0!)
    {
        let mut exact_f32 = base.clone();
        let one = 1.0f32.to_bits() as u64;
        let two = 2.0f32.to_bits() as u64;
        let three = 3.0f32.to_bits() as u64;
        let four = 4.0f32.to_bits() as u64;
        exact_f32.state.xmm[13] = [one | (two << 32), three | (four << 32)];
        exact_f32.state.ymm_hi[13] = [one | (two << 32), three | (four << 32)];
        for off in 0..8 {
            exact_f32.mem[244 + off * 4..244 + (off + 1) * 4]
                .copy_from_slice(&1.0f32.to_le_bytes());
        }
        o.check(&exact_f32, &[0xc4, 0xc3, 0x79, 0x08, 0xc5, 0x00]); // vroundps xmm0, xmm13, 0
        o.check(&exact_f32, &[0xc4, 0xc3, 0x7d, 0x08, 0xc5, 0x00]); // vroundps ymm0, ymm13, 0
        // 3b. vroundps ymm0, [rsi + 244], 0 (SImm9 + 16 overflow in load_avx_lane must not clobber T0!)
        o.check(&exact_f32, &[0xc4, 0xe3, 0x7d, 0x08, 0x86, 0xf4, 0x00, 0x00, 0x00, 0x00]);
    }
    // 2. vrcpss / vrsqrtss with d_num >= 14 (xmm14/xmm15) and dst == s2 (dst != s1)
    // Use exact contracts (x86 hardware rcp/rsqrt 12-bit LUT differs by <= 1.5*2^-12 from exact fdiv/fsqrt).
    {
        let mut rcp = fp_case.clone();
        rcp.state.xmm[0] = [0x3f80_0000u64 | (0x4000_0000u64 << 32), 0x4040_0000u64 | (0x4080_0000u64 << 32)];
        rcp.state.xmm[1] = [0x4080_0000u64 | (0x4100_0000u64 << 32), 0x4120_0000u64 | (0x4140_0000u64 << 32)];
        rcp.state.xmm[14] = [0x4000_0000u64 | (0x40a0_0000u64 << 32), 0x40c0_0000u64 | (0x40e0_0000u64 << 32)];
        rcp.state.xmm[15] = [0x4180_0000u64 | (0x4190_0000u64 << 32), 0x41a0_0000u64 | (0x41b0_0000u64 << 32)];
        let make_want = |dst: usize, s1: usize, lane0_bits: u32, len: u64| {
            let mut st = rcp.state.clone();
            st.rip += len;
            st.xmm[dst] = [
                (rcp.state.xmm[s1][0] & 0xffff_ffff_0000_0000) | lane0_bits as u64,
                rcp.state.xmm[s1][1],
            ];
            st.ymm_hi[dst] = [0, 0];
            st
        };
        o.contract(&rcp, &[0xc5, 0x7a, 0x53, 0xf1], make_want(14, 0, 0x3e80_0000, 4)); // vrcpss xmm14, xmm0, xmm1
        o.contract(&rcp, &[0xc5, 0xfa, 0x53, 0xc9], make_want(1, 0, 0x3e80_0000, 4));  // vrcpss xmm1, xmm0, xmm1
        o.contract(&rcp, &[0xc4, 0x41, 0x02, 0x53, 0xf6], make_want(14, 15, 0x3f00_0000, 5)); // vrcpss xmm14, xmm15, xmm14
        o.contract(&rcp, &[0xc5, 0x7a, 0x52, 0xf1], make_want(14, 0, 0x3f00_0000, 4)); // vrsqrtss xmm14, xmm0, xmm1
        o.contract(&rcp, &[0xc5, 0xfa, 0x52, 0xc9], make_want(1, 0, 0x3f00_0000, 4));  // vrsqrtss xmm1, xmm0, xmm1
    }
    // 3a. vptest ymm0, [rsi + 244] on all-zeros (SImm9 + 16 overflow must not clobber ZF in T0!)
    {
        let mut zt = base.clone();
        zt.state.xmm[0] = [0, 0];
        zt.state.ymm_hi[0] = [0, 0];
        zt.mem[244..276].fill(0);
        o.check(&zt, &[0xc4, 0xe2, 0x7d, 0x17, 0x86, 0xf4, 0x00, 0x00, 0x00]); // vptest ymm0, [rsi+244]
    }
}

// FNINIT leaves the physical contents of empty registers unspecified.
fn ignore_empty(got: &mut GuestState, want: &GuestState) {
    for j in 0..8 {
        if (want.fpu_tw >> (2 * j)) & 3 == 3 {
            got.x87_st[j] = want.x87_st[j];
            got.x87_se[j] = want.x87_se[j];
        }
    }
}

fn adaptive_x87(o: &mut Oracle) {
    // Materialising the old OF at SAHF can clobber the scratch address
    // of the first load. The second load needs the same base and index.
    for value in [0x7fff_ffff, 42, 0xffff_ffff] {
        let mut t = Case::new();
        t.state.gpr[RDX] = value;
        t.state.gpr[RCX] = 8; // naturally aligned for ordered worker loads
        o.check(&t, &[
            0x83, 0xc2, 1, // add edx,1
            0x4c, 0x8b, 0x44, 0x4e, 8, // mov r8,[rsi+rcx*2+8]
            0x9e, // sahf
            0x4c, 0x8b, 0x4c, 0x4e, 16, // mov r9,[rsi+rcx*2+16]
            0x0f, 0x90, 0xc2, // seto dl
        ]);
    }
    // A speculative multiply followed by a guarded sum can defer its
    // only NaN check to the helper return. Replaying must preserve input
    // NaN priority, the sign of an invalid product, flags and the store.
    for prefix in [0xf3, 0xf2] {
        let wide = prefix == 0xf2;
        let one = if wide { 1f64.to_bits() } else { 1f32.to_bits() as u64 };
        let inf = if wide { f64::INFINITY.to_bits() } else { f32::INFINITY.to_bits() as u64 };
        let sign = 1u64 << if wide { 63 } else { 31 };
        let quiet = 1u64 << if wide { 51 } else { 22 };
        let qnan = sign | inf | quiet | 17;
        let snan = inf | 7;
        let tiny = 1u64 << if wide { 52 } else { 23 };
        if wide {
            // Binary64 products can have two independent subnormal
            // operands. Check both payload orders and all MXCSR modes.
            for (a, b) in [
                (1, one + 1), (one | sign, 1), (tiny, one - 1), (tiny - 1, tiny),
                (0, inf), (inf - 1, inf - 1), (snan, qnan), (qnan, snan),
                (1, qnan), (sign, sign), (one + 1, one - 1), (tiny, sign | 1),
            ] {
                for mode in 0..16 {
                    let mut t = Case::new();
                    t.state.mxcsr = 0x1f84 | ((mode & 3) << 13)
                        | ((mode & 4) << 4) | ((mode & 8) << 12);
                    t.state.xmm[1][0] = a;
                    t.state.xmm[2][0] = b;
                    t.state.xmm[15][0] = a;
                    t.mem[1536..1544].copy_from_slice(&b.to_le_bytes());
                    o.check(&t, &[0xf2, 0x0f, 0x59, 0xca]); // xmm1,xmm2
                    o.check(&t, &[0xf2, 0x0f, 0x59, 0x0f]); // xmm1,[rdi]
                    o.check(&t, &[0xf2, 0x44, 0x0f, 0x59, 0xfa]); // xmm15,xmm2
                    o.check(&t, &[
                        0x0f, 0x28, 0xd9, // movaps xmm3,xmm1
                        0xf2, 0x0f, 0x59, 0xda, // mulsd xmm3,xmm2
                        0xf2, 0x0f, 0x11, 0x1f, // movsd [rdi],xmm3
                        0x0f, 0x28, 0xd8, // movaps xmm3,xmm0
                    ]);
                }
            }
        }
        // The final store makes the result observable before the full
        // register overwrite. Include collisions with both intermediates
        // and a source that is shared between the two additions.
        for a in [one, 0, 1, (sign >> 2) - 1, qnan, snan] {
            for mode in 0..16 {
                let mut case = Case::new();
                case.state.mxcsr = 0x1f84 | ((mode & 3) << 13)
                    | ((mode & 4) << 4) | ((mode & 8) << 12);
                case.state.xmm[1][0] = a;
                case.state.xmm[2][0] = one;
                case.state.xmm[3][0] = if a == qnan { snan } else { one | sign };
                // A block can also end at the self-product. Exercise
                // both resident and spilled destinations in isolation.
                case.state.xmm[15] = case.state.xmm[1];
                o.check(&case, &[prefix, 0x0f, 0x59, 0xc9]);
                o.check(&case, &[prefix, 0x45, 0x0f, 0x59, 0xff]);
                for (b, c) in [(2, 3), (1, 3), (2, 1), (1, 1), (2, 2)] {
                    let mut bytes = vec![0x48, 0x39, 0xc8]; // cmp rax,rcx
                    for square in [false, true] {
                        bytes.truncate(3);
                        if square {
                            bytes.extend([prefix, 0x0f, 0x59, 0xc9]);
                        }
                        bytes.extend([
                            prefix, 0x0f, 0x58, 0xc8 | b,
                            prefix, 0x0f, 0x5c, 0xc8 | c,
                            0x0f, 0x92, 0xc1, // setc cl
                            0xf3, 0x0f, 0x7f, 0x0f, // movdqu [rdi],xmm1
                            0x0f, 0x28, 0xcb,
                        ]);
                        o.check(&case, &bytes);
                    }
                }
            }
        }
        for (a, b, c) in [
            (one, one, one), (0, one, sign), (one, one, 1),
            (one, one, tiny), (one, one, inf), (inf, one, inf),
            (inf, 0, one), (one, one, snan), (one, one, qnan),
            (qnan, one, snan), (snan, qnan, one), (qnan, snan, qnan),
        ] {
            for op in [0x58, 0x5c] {
                for rc in 0..4 {
                    let mut t = Case::new();
                    t.state.mxcsr = 0x1f84 | rc << 13;
                    t.state.gpr[RAX] = a;
                    t.state.xmm[0][0] = b;
                    t.state.xmm[2][0] = c;
                    o.check(&t, &[
                        0x66, if wide { 0x48 } else { 0x40 }, 0x0f, 0x6e, 0xc8, // movq/movd
                        prefix, 0x0f, 0x59, 0xc8, // mulsd/mulss xmm1,xmm0
                        prefix, 0x0f, op, 0xca, // add/sub xmm1,xmm2
                        prefix, 0x0f, 0x11, 0x0f, // store to [rdi]
                        0x0f, 0x28, 0xcb, // overwrite xmm1
                    ]);
                }
            }
        }
    }
    // The copy remains usable across an independent operation. Writes
    // to either operand must force a two-source shuffle instead.
    for imm in [0, 0x55, 0xaa, 0xff, 0x39] {
        for dst in [1, 2, 3] {
            let mut case = Case::new();
            case.state.xmm[2] = [0x400000003f800000, 0x4080000040400000];
            case.state.xmm[3][0] = 0x3f800000;
            case.state.xmm[4][0] = 0x40000000;
            o.check(&case, &[
                0x0f, 0x28, 0xca, 0xf3, 0x0f, 0x58, 0xc4 | dst << 3,
                0x0f, 0xc6, 0xca, imm,
            ]);
        }
    }
    let mut t = Case::new();
    // Compare the full legacy save image including last-instruction fields.
    for short in [false, true] {
        let mut code = vec![
            0xd9, 0xe8, 0xd9, 0xee, 0xd9, 0xeb, 0xd9, 0xed, 0xd9, 0xe9, 0xd9, 0xea, 0xd9, 0xec,
            0xd9, 0xe8, 0xd9, 0xf7,
        ];
        if short {
            code.push(0x66)
        }
        code.extend([0xdd, 0x37]);
        if short {
            code.push(0x66)
        }
        code.extend([0xdd, 0x27]);
        let expected = native::capture(&code, t.state.clone(), t.mem, true);
        let got = o.request(&t, &code);
        o.total += 1;
        if got != expected {
            o.failed += 1;
            eprintln!(
                "x87 image mismatch short={short}: SW {:x} -> {:x}, TW {:x} -> {:x}, memory {:?}",
                expected.0.fpu_sw,
                got.0.fpu_sw,
                expected.0.fpu_tw,
                got.0.fpu_tw,
                (0..PAGE).find(|&i| expected.1[i] != got.1[i])
            );
        }
    }
    // FXSAVE exposes the pending instruction and data address in both
    // layouts. FNSTENV masks the exception before the native return.
    // Vary bit 47 independently of the high word. Both FX layouts
    // accept the same bytes but interpret address fields differently.
    for (rex, ip, dp) in [
        (false, 0x111122223333u64, 0x444455556666u64),
        (true, 0x111122223333, 0x444455556666),
        (false, 0x1234_8000_0000_0000, 0x5678_7fff_ffff_ffff),
        (true, 0x1234_8000_0000_0000, 0x5678_7fff_ffff_ffff),
        (false, 0xffff_7fff_ffff_ffff, 0x0000_8000_0000_0000),
        (true, 0xffff_7fff_ffff_ffff, 0x0000_8000_0000_0000),
    ] {
        for pending in [false, true] {
            let src = &mut t.mem[512..1024];
            src.fill(0);
            src[..2].copy_from_slice(&(if pending { 0x35fu16 } else { 0x37f }).to_le_bytes());
            src[2..4].copy_from_slice(&(if pending { 0x80a0u16 } else { 0x20 }).to_le_bytes());
            src[6..8].copy_from_slice(&0x629u16.to_le_bytes());
            src[8..16].copy_from_slice(&ip.to_le_bytes());
            src[16..24].copy_from_slice(&dp.to_le_bytes());
            src[24..28].copy_from_slice(&0x1f80u32.to_le_bytes());
            let mut seq = vec![];
            for op in [0x0e, 0x07] {
                if rex {
                    seq.push(0x48);
                }
                seq.extend([0x0f, 0xae, op]);
            }
            seq.extend([0xd9, 0xb7, 0x00, 0x02, 0x00, 0x00, 0xdb, 0xe3]);
            // No guest computation follows FXRSTOR. The local MXCSR
            // capability mask may include AMD-specific extension bits.
            let (want, mut mem) = native::capture(&seq, t.state.clone(), t.mem, true);
            let (got, actual) = o.request(&t, &seq);
            mem[1566..1568].fill(0);
            o.total += 1;
            if got != want || mem != actual {
                o.failed += 1;
                eprintln!(
                    "FX metadata rex={rex} pending={pending} ip={ip:x} dp={dp:x}, byte {:?}",
                    (0..PAGE).find(|&i| mem[i] != actual[i])
                );
            }
        }
    }
    t = Case::new();
    let mut check = |t: &Case, seq: &[u8]| {
        let (want, mem) = native::capture(seq, t.state.clone(), t.mem, true);
        let (mut got, actual) = o.request(t, seq);
        ignore_empty(&mut got, &want);
        o.total += 1;
        if want != got || mem != actual {
            o.failed += 1;
            if o.failed < 12 {
                eprintln!(
                    "ip/dp/op {:x?} -> {:x?}",
                    [want.x87_ip, want.x87_dp, want.x87_info],
                    [got.x87_ip, got.x87_dp, got.x87_info]
                );
                eprintln!(
                    "x87 {seq:02x?} at cw={:x}, sw/tw {:x}/{:x} -> {:x}/{:x}, stack {:x?} {:x?} -> {:x?} {:x?}, flags {:x}->{:x}, mem {:?}",
                    t.state.fpu_cw,
                    want.fpu_sw,
                    want.fpu_tw,
                    got.fpu_sw,
                    got.fpu_tw,
                    want.x87_st,
                    want.x87_se,
                    got.x87_st,
                    got.x87_se,
                    want.rflags,
                    got.rflags,
                    (0..PAGE).find(|&i| mem[i] != actual[i])
                );
            }
        }
    };
    // Load a pending exception under every combination of C0..C3 and
    // TOP. No-wait stores must neither raise it nor touch RFLAGS. SAHF
    // must preserve OF, including when it is still deferred by ADD.
    for high in 0..128u8 {
        let mut case = Case::new();
        case.mem[512..540].fill(0);
        case.mem[512..514].copy_from_slice(&0x037eu16.to_le_bytes());
        case.mem[516..518].copy_from_slice(&[1, high]);
        case.mem[520..522].fill(0xff);
        case.state.gpr[RAX] = 0xfedc_ba98_7654_3210;
        case.state.gpr[RCX] = if high & 1 == 0 { 127 } else { 255 };
        let mut code = vec![
            0xd9, 0x26, // fldenv [rsi]
            0x80, 0xc1, 1, // add cl,1
            0xd9, 0x7f, 1, // fnstcw [rdi+1]
            0xdd, 0x7f, 3, // fnstsw [rdi+3]
            0xdf, 0xe0, // fnstsw ax
        ];
        check(&case, &code);
        code.extend([0x9e, 0xdb, 0xe2]); // sahf, fnclex
        check(&case, &code);
        code.extend([0x0f, 0x90, 0xc2, 0x0f, 0x92, 0xc6]); // seto dl, setb dh
        check(&case, &code);
        // With OF dead, dropping the old flag descriptor must still
        // leave the transferred carry available to the next ADC.
        check(&case, &[0x80, 0xc1, 1, 0x9e, 0x11, 0xca]);
    }
    // All eight logical operands, including TOP wraparound. Use pairs
    // that collapse to one binary64 value and both orders of signed zero.
    let j = 1u64 << 63;
    let numbers = [
        (0, 0u16), (0, 0x8000), (j, 1), (j, 0x3fff), (j + 1, 0x3fff),
        (j, 0xbfff), (j + 1, 0xbfff), (u64::MAX, 0xfffe), (1, 0), (j + 1, 0x7fff),
    ];
    for top in 0..8usize {
        for rhs in 0..8usize {
            for (n, &left) in numbers.iter().enumerate() {
                let mut case = Case::new();
                let env = &mut case.mem[512..620];
                env.fill(0);
                env[..2].copy_from_slice(&0x037fu16.to_le_bytes());
                env[4..6].copy_from_slice(&(0x4704 | (top as u16) << 11).to_le_bytes());
                let right = numbers[(n + [1, 9, 5, 2, 3, 6, 0, 4][top]) % numbers.len()];
                for (slot, (sig, se)) in [(rhs, right), (0, left)] {
                    let start = 28 + 10 * slot;
                    env[start..start+8].copy_from_slice(&sig.to_le_bytes());
                    env[start+8..start+10].copy_from_slice(&se.to_le_bytes());
                }
                for (op, base) in [(0xd8, 0xd0), (0xdd, 0xe0)] {
                    check(&case, &[
                        0xdd, 0x26, // frstor [rsi]
                        0x48, 0x39, 0xc8, // cmp rax,rcx
                        op, base + rhs as u8, // fcom or fucom st(i)
                        0xdf, 0xe0, 0x9e, // fnstsw ax, sahf
                    ]);
                }
            }
        }
    }
    // Obsolete controls retain the preceding FIP/FOP. The alternate
    // register-store encoding instead records its own opcode.
    for prefix in [&[][..], &[0x66], &[0x2e], &[0xf2], &[0xf3]] {
        for tail in [0xe0, 0xe1, 0xe4] {
            let mut code = vec![0xd9, 0xe8, 0xd9, 0xeb];
            code.extend(prefix);
            code.extend([0xdb, tail, 0xdd, 0x37]);
            check(&t, &code);
        }
        for slot in 0..8 {
            for freed in [0, slot] {
                let mut code = [0xd9, 0xe8, 0xd9, 0xeb].repeat(4);
                code.extend([0xd9, 0xe0, 0xd9, 0xe5, 0xdd, 0xc0 + freed]);
                code.extend(prefix);
                code.extend([0xd9, 0xd8 + slot, 0xdd, 0x37]);
                check(&t, &code);
            }
        }
        for depth in 0..=8 {
            for slot in 0..8 {
                let mut code = [0xd9, 0xe8, 0xd9, 0xeb].repeat(4);
                code.extend([0xdd, 0xd8].repeat(8-depth));
                code.extend(prefix);
                code.extend([0xd9, 0xd8 + slot, 0xdd, 0x37]);
                check(&t, &code);
            }
        }
    }
    for prefix in [0x64, 0x65, 0x2e, 0x67, 0xf2, 0xf3] {
        for op in [0xfa, 0xfe, 0xff, 0xf0, 0xf2] {
            check(&t, &[0xd9, 0xe8, prefix, 0xd9, op]);
        }
    }

    // Restore both legacy layouts with deliberately inconsistent full
    // tags. Check the immediate state and the entire saved register file.
    for stride in [2, 4] {
        for top in 0u16..8 {
            for tags in [0u16, 0x5555, 0xaaaa, 0xffff, 0x8c39, 0x3cc3, 0xe4e4, 0x1b1b] {
                let mut case = Case::new();
                let image = &mut case.mem[512..620];
                image.fill(0);
                for (k, value) in [0x37f, 0x4700 | top << 11, tags].iter().enumerate() {
                    image[k * stride..k * stride + 2].copy_from_slice(&value.to_le_bytes());
                }
                for j in 0..8 {
                    let start = 7 * stride + 10 * j;
                    let sig = [0, 1 << 63, 1, 1 << 63, u64::MAX, 77, 0, 1 << 63][j];
                    let se = [0u16, 0x3fff, 0x8000, 0, 0xffff, 0x4000, 0x8000, 0x8002][j];
                    image[start..start + 8].copy_from_slice(&sig.to_le_bytes());
                    image[start + 8..start + 10].copy_from_slice(&se.to_le_bytes());
                }
                for full in [false, true] {
                    let mut code = if full { vec![] } else { [0xd9, 0xe8, 0xd9, 0xee].repeat(4) };
                    if stride == 2 {
                        code.push(0x66);
                    }
                    code.extend([if full { 0xdd } else { 0xd9 }, 0x26]);
                    check(&case, &code);
                    code.extend([0xdd, 0x37]);
                    check(&case, &code);
                }
            }
        }
    }

    // Both the first operation and a subsequent one on occupied aliases
    // must produce the full native register image. Include mixed x87 tags,
    // odd source addresses, oversized shifts and the PMADDWD overflow case.
    let mut random = Random(0x84ea_5791_d217_c1a9);
    for trial in 0..24 {
        let mut case = Case::new();
        let count = [0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 255, 256, 1 << 40, u64::MAX]
            .get(trial).copied().unwrap_or_else(|| random.next());
        let a = if trial == 16 { 0x8000800080008000 } else { random.next() };
        let b = if trial == 16 { a } else { count };
        let top = trial & 7;
        let image = &mut case.mem[512..640];
        image[..108].fill(0);
        image[..2].copy_from_slice(&0x37fu16.to_le_bytes());
        image[4..6].copy_from_slice(&(0x4700 | (top as u16) << 11).to_le_bytes());
        image[8..10].copy_from_slice(&[0xff, 0x33, 0, 0x30].map(|v| [v, v])[trial % 4]);
        for j in 0..8 {
            let pos = 28 + 10 * ((8 + j - top) & 7);
            let m = match j { 6 => a, 7 => b, _ => random.next() };
            image[pos..pos + 8].copy_from_slice(&m.to_le_bytes());
            image[pos + 8..pos + 10].copy_from_slice(&0x3fffu16.to_le_bytes());
        }
        image[113..121].copy_from_slice(&b.to_le_bytes());
        let mut run = |op: &[u8]| {
            let mut code = vec![0xdd, 0x26, 0x48, 0x39, 0xc8]; // FRSTOR, CMP RAX,RCX
            if trial >= 12 {
                code.extend([0x0f, 0x6f, 0xd3]); // MOVQ MM2,MM3
            }
            code.extend(op);
            code.extend([0x0f, 0x92, 0xc1, 0xdd, 0x37]); // SETC CL, FNSAVE
            check(&case, &code);
        };
        for op in [
            0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b,
            0x74, 0x75, 0x76, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd8, 0xd9, 0xda, 0xdb,
            0xdc, 0xdd, 0xde, 0xdf, 0xe0, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe8, 0xe9,
            0xea, 0xeb, 0xec, 0xed, 0xee, 0xef, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6,
            0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe,
        ] {
            run(&[0x0f, op, 0xf7]); // MM6, MM7
            run(&[0x0f, op, 0x76, 113]); // MM6, [RSI+113]
            run(&[0x0f, op, 0xf6]); // MM6, MM6
        }
        for op in 0x71..=0x73 {
            for ext in [2, 4, 6] {
                if op != 0x73 || ext != 4 {
                    run(&[0x0f, op, 0xc6 | ext << 3, count as u8]);
                }
            }
        }
        let imm = (trial * 37) as u8;
        run(&[0x0f, 0x70, 0xf7, imm]); // PSHUFW
        run(&[0x0f, 0x70, 0x76, 113, imm]);
        run(&[0x0f, 0xc4, 0xf0, imm]); // PINSRW
        run(&[0x0f, 0xc4, 0x76, 113, imm]);
        run(&[0x0f, 0xc5, 0xc6, imm]); // PEXTRW
        run(&[0x0f, 0xd7, 0xc6]); // PMOVMSKB
        run(&[0x4c, 0x0f, 0xc5, 0xfe, imm]);
        run(&[0x4c, 0x0f, 0xd7, 0xfe]);

        // Legacy conversions can use high XMM registers but only eight
        // physical MMX aliases. Compare live XMM, MXCSR, CF and all slots.
        case.state.mxcsr |= ((trial as u32 & 3) << 13) | ((trial as u32 & 4) << 4)
            | ((trial as u32 & 8) << 12);
        for xmm in [1, 14, 15] {
            case.state.xmm[xmm] = [a, b];
            for op in [0x2a, 0x2c, 0x2d] {
                for wide in [false, true] {
                    for memory in [false, true] {
                        let mut code = vec![0xdd, 0x26, 0x48, 0x39, 0xc8];
                        if wide {
                            code.push(0x66);
                        }
                        let out = op == 0x2a;
                        if xmm >= 8 && (out || !memory) {
                            code.push(if out { 0x44 } else { 0x41 });
                        }
                        let x = (xmm & 7) as u8;
                        let reg = if out { x } else { 6 };
                        let rm = if out { 6 } else { x };
                        code.extend([0x0f, op]);
                        if memory {
                            code.extend([0x46 | reg << 3, 112]);
                        } else {
                            code.push(0xc0 | reg << 3 | rm);
                        }
                        code.extend([0x0f, 0x92, 0xc1, 0xdd, 0x37]);
                        check(&case, &code);
                    }
                }
            }
        }
    }

    // PXOR establishes zero upper lanes. A later scalar add must preserve
    // the second value supplied in the meantime by the MMX instruction.
    for (op, prefix) in [
        (&[0x0f, 0x2a, 0xd5][..], 0xf3),
        (&[0x0f, 0x2a, 0x16], 0xf3),
        (&[0x66, 0x0f, 0x2a, 0xd5], 0xf2),
        (&[0x66, 0x0f, 0x2a, 0x16], 0xf2),
        (&[0xf3, 0x0f, 0xd6, 0xd5], 0xf3),
    ] {
        let mut case = Case::new();
        case.mem[512..520].copy_from_slice(&0x0000000700000003u64.to_le_bytes());
        let mut code = vec![0x0f, 0x6f, 0x2e, 0x66, 0x0f, 0xef, 0xc0, 0x66, 0x0f, 0xef, 0xd2];
        code.extend(op);
        code.extend([prefix, 0x0f, 0x58, 0xd0, 0x0f, 0x77]);
        check(&case, &code);
    }

    // The implicit MASKMOVQ address uses EDI with 67h. Give RDI a
    // nonzero high half in that case. The source and mask are physical
    // slots even when TOP changes. Compare every byte after SFENCE.
    for mask in 0..256u16 {
        let mut case = Case::new();
        let top = (mask & 7) as usize;
        let src = &mut case.mem[512..620];
        src.fill(0);
        src[..2].copy_from_slice(&0x37fu16.to_le_bytes());
        src[4..6].copy_from_slice(&((top as u16) << 11).to_le_bytes());
        src[8..10].copy_from_slice(&0xff3fu16.to_le_bytes());
        for j in 0..8 {
            let slot = (top + j) & 7;
            for k in 0..8 {
                src[28 + 10 * j + k] = if slot == 5 {
                    0x39 | (((mask >> k) & 1) as u8) << 7
                } else {
                    (slot * 16 + k) as u8
                };
            }
            src[37 + 10 * j] = 0x40;
        }
        case.state.gpr[RDI] += top as u64;
        for op in [
            &[0x0f, 0xf7, 0xd5][..],      // MASKMOVQ MM2,MM5
            &[0x0f, 0xf7, 0xed],          // MASKMOVQ MM5,MM5
            &[0x0f, 0xe7, 0x57, 8],       // MOVNTQ [RDI+8],MM2
            &[0x0f, 0xe7, 0x14, 0x4f],    // MOVNTQ [RDI+RCX*2],MM2
            &[0x67, 0x0f, 0xf7, 0xd5],    // MASKMOVQ via EDI
        ] {
            if op[0] == 0x67 {
                case.state.gpr[RDI] |= 1 << 32;
            }
            let mut code = vec![0xdd, 0x26, 0x80, 0xc1, 1]; // FRSTOR [RSI], ADD CL,1
            code.extend(op);
            code.extend([0x0f, 0xae, 0xf8, 0x0f, 0x92, 0xc2]); // SFENCE, SETC DL
            check(&case, &code);
        }
    }

    // MMX addresses physical registers. Initialise even the stale payloads
    // and vary TOP before reading, writing or emptying the register file.
    for depth in 0..8 {
        for op in [
            &[0x0f, 0x77][..],               // EMMS
            &[0xf3, 0x0f, 0xd6, 0xcf],       // MOVQ2DQ XMM1,MM7
            &[0xf3, 0x44, 0x0f, 0xd6, 0xfe], // MOVQ2DQ XMM15,MM6
            &[0xf2, 0x0f, 0xd6, 0xf1],       // MOVDQ2Q MM6,XMM1
            &[0xf2, 0x41, 0x0f, 0xd6, 0xff], // MOVDQ2Q MM7,XMM15
            &[0x0f, 0x6f, 0x0e],             // MOVQ MM1,[RSI]
            &[0x0f, 0x7f, 0x76, 16],         // MOVQ [RSI+16],MM6
            &[0x0f, 0x6f, 0xfe],             // MOVQ MM7,MM6
            &[0x0f, 0x6e, 0xd8],             // MOVD MM3,EAX
            &[0x0f, 0x7e, 0xf0],             // MOVD EAX,MM6
            &[0x48, 0x0f, 0x6e, 0xd8],       // MOVQ MM3,RAX
            &[0x48, 0x0f, 0x7e, 0xf0],       // MOVQ RAX,MM6
            &[0x0f, 0x6e, 0x16],             // MOVD MM2,[RSI]
            &[0x0f, 0x7e, 0x76, 16],         // MOVD [RSI+16],MM6
        ] {
            for emms in [false, true] {
                let mut code = [0xd9, 0xe8, 0xd9, 0xee].repeat(4);
                code.extend([0xdd, 0xd8].repeat(8 - depth));
                code.extend([0xd9, 0xe5]); // FXAM
                code.extend(op);
                if emms {
                    code.extend([0x0f, 0x77]);
                }
                code.extend([0xdd, 0x37]);
                check(&Case::new(), &code);
            }
        }
    }

    // Check physical stack shape, C2, exception priority and result bits.
    // Larger numerical sweeps report low-bit and C1 differences separately.
    let integer = 1u64 << 63;
    for op in [0xfe, 0xff, 0xfb, 0xf2, 0xf0] {
        check(&t, &[0xd9, op]);
        for (mant, exp) in [
            (0, 0u16),
            (0, 0x8000),
            (1, 0),
            (integer - 1, 0),
            (integer, 0),
            (integer, 1),
            (integer, 0x3fdf),
            (integer, 0x3fff),
            (integer, 0xbfff),
            (0xc90f_daa2_2168_c234, 0x3fff),
            (0xc90f_daa2_2168_c235, 0x3fff),
            (0xc90f_daa2_2168_c235, 0x4000),
            (integer, 0x403e),
            (u64::MAX, 0xfffe),
            (integer, 0x7fff),
            (integer + 1, 0x7fff),
            (u64::MAX, 0xffff),
            (17, 0x4000),
        ] {
            t.mem[512..520].copy_from_slice(&mant.to_le_bytes());
            t.mem[520..522].copy_from_slice(&exp.to_le_bytes());
            for pc in [0x7f, 0x27f, 0x37f] {
                for rc in [0, 0x400, 0x800, 0xc00] {
                    t.state.fpu_cw = pc | rc;
                    check(&t, &[0xdb, 0x2e, 0xd9, op]);
                }
            }
            for mask in [1, 2, 16, 32] {
                t.state.fpu_cw = 0x37f ^ mask;
                check(&t, &[0xdb, 0x2e, 0xd9, op]);
            }
            t.state.fpu_cw = 0x37f;
            if matches!(op, 0xfb | 0xf2) {
                let mut full = [0xdb, 0x2e].repeat(8);
                full.extend([0xd9, op]);
                check(&t, &full);
            }
            if exp == 0x403e {
                check(&t, &[0xdb, 0x2e, 0xd9, op, 0xd9, 0xee, 0xd9, op]);
            }
        }
    }
    let operands = [
        (0u64, 0u16),
        (0, 0x8000),
        (1, 0),
        (integer, 1),
        (integer, 0x3ffe),
        (integer, 0xbffe),
        (integer, 0x3fff),
        (integer, 0xbfff),
        (integer, 0x4000),
        (integer, 0xc000),
        (integer, 0x7fff),
        (integer, 0xffff),
        (integer | (integer >> 1) | 11, 0x7fff),
        (integer + 1, 0xffff),
        (integer, 0x7ffe),
        (17, 0x4000),
    ];
    for op in [0xf3, 0xf1, 0xf9] {
        t = Case::new();
        check(&t, &[0xd9, op]);
        check(&t, &[0xd9, 0xe8, 0xd9, op]);
        for (x, xe) in operands {
            t.mem[512..520].copy_from_slice(&x.to_le_bytes());
            t.mem[520..522].copy_from_slice(&xe.to_le_bytes());
            for (y, ye) in operands {
                t.mem[528..536].copy_from_slice(&y.to_le_bytes());
                t.mem[536..538].copy_from_slice(&ye.to_le_bytes());
                for cw in [
                    0x37f, 0x77f, 0xb7f, 0xf7f, 0x7f, 0x27f, 0x37e, 0x37d, 0x37b, 0x377, 0x36f,
                    0x35f,
                ] {
                    t.state.fpu_cw = cw;
                    check(&t, &[0xdb, 0x6e, 16, 0xdb, 0x2e, 0xd9, op]);
                }
            }
        }
    }
    // Combined masks can expose a wrapped result before FWAIT. Check
    // the physical stack, metadata and priority on a tiny angle, a
    // logarithm that overflows and the observed Ryzen reduction of
    // log2(1 + 0.5) times the largest subnormal.
    for (op, x, xe, y, ye) in [
        (0xf3, u64::MAX, 0x7ffeu16, integer, 1u16),
        (0xf1, u64::MAX, 0x7ffe, u64::MAX, 0x7ffe),
        (0xf9, integer, 0x3ffe, integer - 1, 0),
    ] {
        t = Case::new();
        t.mem[512..520].copy_from_slice(&x.to_le_bytes());
        t.mem[520..522].copy_from_slice(&xe.to_le_bytes());
        t.mem[528..536].copy_from_slice(&y.to_le_bytes());
        t.mem[536..538].copy_from_slice(&ye.to_le_bytes());
        for rc in 0..4 {
            for masks in 0..64 {
                t.state.fpu_cw = 0x340 | (rc << 10) | masks;
                check(&t, &[0xdb, 0x6e, 16, 0xdb, 0x2e, 0xd9, op]);
            }
        }
    }
    // Logarithm paths with a widely separated exponent or a tiny
    // argument. Vary both signs of ST(1) and all rounding modes.
    t = Case::new();
    let mut r = Random(0x1942_27bd);
    for i in 0..1536 {
        let plus = i % 2 != 0;
        let xe: u16 = if plus {
            (0x3fb0 - (r.next() % 0x3faf) as u16) | ((r.next() >> 48) as u16 & 0x8000)
        } else {
            1 + (r.next() % 0x2000) as u16
        };
        let ye: u16 = (0x3fe0 + (r.next() % 63) as u16) | ((r.next() >> 48) as u16 & 0x8000);
        t.mem[512..520].copy_from_slice(&(integer | r.next()).to_le_bytes());
        t.mem[520..522].copy_from_slice(&xe.to_le_bytes());
        t.mem[528..536].copy_from_slice(&(integer | r.next()).to_le_bytes());
        t.mem[536..538].copy_from_slice(&ye.to_le_bytes());
        t.state.fpu_cw = [0x7f, 0x27f, 0x37f][i % 3] | (((i as u16 >> 1) & 3) << 10);
        let op = if plus { 0xf9 } else { 0xf1 };
        check(&t, &[0xdb, 0x6e, 16, 0xdb, 0x2e, 0xd9, op]);
    }
    t = Case::new();
    for seq in [
        &[0xdd, 0x06, 0xd9, 0xe8, 0xd9, 0xd0, 0xd9, 0x37][..],
        &[0xdd, 0x06, 0xdb, 0xe3, 0xd9, 0x37],
        &[0xdd, 0x06, 0xd9, 0x37, 0xd9, 0xe8, 0xd9, 0x27],
        &[0xdd, 0x06, 0x66, 0xd9, 0x37, 0xd9, 0xe8, 0x66, 0xd9, 0x27],
        &[
            0xdd, 0x44, 0x24, 32, 0xd9, 0xe8, 0xdb, 0xe2, 0x9b, 0xd9, 0x37,
        ],
        &[0x48, 0xdd, 0x46, 8, 0xd9, 0x37],
        &[0x67, 0xd9, 0x46, 12, 0xd9, 0x37],
    ] {
        check(&t, seq);
    }
    // Establish sticky DE and PE before the second expression, then
    // test both sides of the absorption threshold and guard rejections.
    t.mem[528..536].copy_from_slice(&1u64.to_le_bytes());
    for pc in [0x27f, 0x37f] {
        for rc in [0, 0x400, 0x800, 0xc00] {
            t.state.fpu_cw = pc | rc;
            for x in [
                65u64 << 52,
                66 << 52,
                (1 << 63) | (66 << 52),
                1.25f64.to_bits(),
                f64::MAX.to_bits(),
            ] {
                t.mem[3616..3624].copy_from_slice(&x.to_le_bytes());
                for y in [
                    0u64,
                    1,
                    3,
                    1 << 31,
                    (1 << 52) - 1,
                    1 << 52,
                    1 << 63,
                    (1 << 63) + 1,
                    (1 << 63) + (1 << 52) - 1,
                ] {
                    t.mem[3632..3640].copy_from_slice(&y.to_le_bytes());
                    let seq = [
                        0xd9, 0xe8, 0xdc, 0x46, 16, 0xdd, 0x1f, 0xdd, 0x44, 0x24, 32, 0xdd, 0x44,
                        0x24, 48, 0xde, 0xc1, 0xdd, 0x5c, 0x24, 40,
                    ];
                    check(&t, &seq);
                    if x == 1.25f64.to_bits() || x == (1 << 63) | (66 << 52) {
                        // Initialise all slots, then inspect even the popped
                        // registers via FNSAVE. MMX aliases their low 64 bits.
                        let mut image = [0xd9, 0xe8].repeat(8);
                        image.extend([0xdd, 0xd8].repeat(8));
                        image.extend(seq);
                        image.extend([0xdd, 0x37]);
                        check(&t, &image);
                    }
                }
            }
        }
    }
    // A directed store may saturate at DBL_MAX even though ST(0) has
    // crossed into the next binade. Change the first addend on the back
    // edge so translating the saturated value would give a wrong sum.
    for pc in [0x27f, 0x37f] {
        for (sign, rc) in [
            (0, 0x400),
            (0, 0xc00),
            (1u64 << 63, 0x800),
            (1 << 63, 0xc00),
        ] {
            let mut t = Case::new();
            t.state.fpu_cw = pc | rc;
            t.state.gpr[RAX] = 2;
            for (offset, raw) in [
                (32, 0x7fef_cc83_ffe4_8348u64),
                (48, 0x7fc3_43b5_d5de_d6fe),
                (56, 0x7fe5_89d4_5667_323a),
            ] {
                t.mem[3584 + offset..3592 + offset].copy_from_slice(&(raw | sign).to_le_bytes());
            }
            let code = [
                0xdd, 0x44, 0x24, 32, 0xdd, 0x44, 0x24, 48, 0xde, 0xc1, 0xdd, 0x5c, 0x24, 40, 0xf2,
                0x0f, 0x10, 0x44, 0x24, 56, 0xf2, 0x0f, 0x11, 0x44, 0x24, 32, 0xff, 0xc8, 0x75,
                0xe2,
            ];
            check(&t, &code);
        }
    }
    // FLD / arithmetic / FSTP with one live stack payload. FNSAVE
    // checks every alias, including the untouched second slot. Repeat
    // each expression to cover entry with PE already sticky.
    for modrm in [0x44, 0x64, 0x4c, 0x74, 0] {
        for cw in [0x7fu16, 0x27f, 0x37f, 0x67f, 0xa7f, 0xe7f] {
            for (x, y) in [
                (1.25f64.to_bits(), 0.0625f64.to_bits()),
                (1.25f64.to_bits(), 0.1f64.to_bits()),
                (1.25f64.to_bits(), 1.25f64.to_bits()),
                (1.25f64.to_bits(), (-1.25f64).to_bits()),
                ((-1.25f64).to_bits(), 0.0625f64.to_bits()),
                (1.25f64.to_bits(), 0),
                (0, 1),
                (1, 1.25f64.to_bits()),
                (0x7ff0_0000_0000_0001, 0x7ff8_0000_0000_0002),
                (f64::MAX.to_bits(), f64::MIN_POSITIVE.to_bits()),
                ((768u64 << 52) | 1, 1279u64 << 52),
                (1279u64 << 52, 768u64 << 52),
                (0x3ff0_0000_0000_0001, 0xbff0_0000_0000_0000),
            ] {
                for depth in [0, 1] {
                    let mut t = Case::new();
                    t.mem[3616..3624].copy_from_slice(&x.to_le_bytes());
                    t.mem[3632..3640].copy_from_slice(&y.to_le_bytes());
                    t.mem[3648..3650].copy_from_slice(&cw.to_le_bytes());
                    let mut code = [0xd9, 0xe8].repeat(8);
                    code.extend([0xdd, 0xd8].repeat(8 - depth));
                    code.extend([0x83, 0xc3, 1, 0xd9, 0x6c, 0x24, 64]);
                    for _ in 0..2 {
                        code.extend([0xdd, 0x44, 0x24, 32]);
                        if modrm == 0 {
                            code.extend([0xd9, 0xfa]);
                        } else {
                            code.extend([0xdc, modrm, 0x24, 48]);
                        }
                        code.extend([0xdd, 0x5c, 0x24, 40]);
                    }
                    code.extend([0xdd, 0x37, 0x83, 0xd3, 0]);
                    check(&t, &code);
                }
            }
        }
    }
    // Unmask a previously sticky precision exception without waiting.
    for mask in 0..64u16 {
        let mut t = Case::new();
        t.mem[512..514].copy_from_slice(&(0x87c0 | mask).to_le_bytes());
        t.mem[520..528].copy_from_slice(&3f64.to_le_bytes());
        check(&t, &[0xd9, 0xe8, 0xdc, 0x76, 8, 0xd9, 0x2e, 0xdf, 0xe0]);
    }
    // A denormal memory operand does not raise DE when ST(0) is a
    // quiet NaN. Infinity and finite operands distinguish this from
    // suppressing DE on every operation. Clear any earlier exception.
    for x in [
        0x7ff8_0000_0000_0001,
        f64::INFINITY.to_bits(),
        1f64.to_bits(),
        0,
    ] {
        for op in [0x46, 0x4e, 0x56, 0x5e, 0x66, 0x6e, 0x76, 0x7e] {
            let mut t = Case::new();
            t.mem[512..520].copy_from_slice(&x.to_le_bytes());
            t.mem[520..528].copy_from_slice(&1u64.to_le_bytes());
            check(&t, &[0xdd, 0x06, 0xdb, 0xe2, 0xdc, op, 8, 0xdf, 0xe0]);
        }
    }

    // Indexed reductions. Inspect the live accumulator and popped MM6
    // payload with FNSAVE, and check that DEC preserves incoming carry.
    let mut terms = Random(0x63c4_fdb1_7315_423a);
    for form in 0..3 {
        for j in 0..512 {
            let mut t = Case::new();
            t.state.gpr[RAX] = 9;
            t.state.gpr[RBX] = if j & 1 != 0 { u32::MAX as u64 } else { 0 };
            t.state.fpu_cw = [0x27f, 0x37f, 0x77f, 0xb7f, 0xf7f, 0x07f, 0x37b, 0x67f][j / 64];
            for i in 0..9 {
                for (side, base) in [512, 1536].into_iter().enumerate() {
                    let offset = base + i * 8;
                    let mut bits = ((1 + terms.next() % 1024) as f64 / 1024.0).to_bits();
                    if i == (j / 16) % 4 + 1 && side == if form == 1 { (j / 16) % 2 } else { 0 } {
                        bits = match j % 16 {
                            0 => 0,
                            1 => 1,
                            2 => 1011 << 52,
                            3 => (1011 << 52) - 1,
                            4 => (1011 << 52) + 1,
                            5 => 1037 << 52,
                            6 => (1037 << 52) - (1 << 27),
                            7 => (1037 << 52) - 1,
                            8 => (-1.5f64).to_bits(),
                            9 => 0x7ff0_0000_0000_0012,
                            10 => f64::INFINITY.to_bits(),
                            11 => 0.1f64.to_bits(),
                            12 => 0x8000_0000_0000_0000,
                            13 => 0x7ff8_0000_0000_0055,
                            _ => terms.next(),
                        };
                    }
                    // Several near-maximal products must exhaust the proof.
                    if j % 16 == 15 && i > 4 {
                        bits = (16383.0f64).to_bits();
                    }
                    t.mem[offset..offset + 8].copy_from_slice(&bits.to_le_bytes());
                }
            }
            let mut code = [0xd9, 0xe8].repeat(8);
            code.extend([0xdd, 0xd8].repeat(8));
            code.extend([0x83, 0xc3, 1, 0xd9, 0xee]); // add ebx,1; fldz
            let start = code.len();
            code.extend([if form == 0 { 0xdc } else { 0xdd }, 0x44, 0xc6, 0xf8]);
            if form == 1 {
                code.extend([0xdc, 0x4c, 0xc7, 0xf8, 0xde, 0xc1]); // fmul [rdi+rax*8-8]; faddp
            } else if form == 2 {
                code.extend([0xd8, 0xc8, 0xde, 0xc1]); // fmul st,st; faddp
            }
            code.extend([0x48, 0xff, 0xc8, 0x75]);
            code.push((start as isize - code.len() as isize - 1) as u8);
            code.extend([0xdd, 0x37, 0x83, 0xd3, 0]); // fnsave [rdi]; adc ebx,0
            check(&t, &code);
        }
    }

    // Compare a live accumulator, a popped product and a changing
    // control word. Include midpoint ties and a carry across 2.0.
    for cw in [0x7f, 0x27f, 0x37f, 0x77f, 0xb7f, 0xf7f, 0x37b] {
        for (x, y) in [
            (1.25f64.to_bits(), 959u64 << 52),
            (1.25f64.to_bits(), 960u64 << 52 | 1 << 51),
            (1.25f64.to_bits(), 998u64 << 52),
            (1.25f64.to_bits(), 0.1f64.to_bits()),
            (1.25f64.to_bits(), 1f64.to_bits() | 1 << 32),
            (1.25f64.to_bits() + 1, 1f64.to_bits() + 1),
            (1.875f64.to_bits(), 0.03125f64.to_bits()),
            ((-1.25f64).to_bits(), (-0.1f64).to_bits()),
            ((-1.25f64).to_bits(), 0.1f64.to_bits()),
            (0, 0),
            (1, 3),
            (1.25f64.to_bits(), 1),
            (f64::MAX.to_bits(), f64::MAX.to_bits()),
            (0x7ff0_0000_0000_0001, 1),
            (f64::INFINITY.to_bits(), f64::NEG_INFINITY.to_bits()),
        ] {
            for mode in 0..3 {
                if mode == 2 && cw != 0x37f {
                    continue;
                }
                let mut t = Case::new();
                t.state.fpu_cw = cw;
                t.state.gpr[RAX] = if mode == 2 { 0 } else { 11 };
                t.state.gpr[RBX] = if y & 1 == 0 { u32::MAX as u64 } else { 0 };
                t.mem[3616..3624].copy_from_slice(&x.to_le_bytes());
                t.mem[3632..3640].copy_from_slice(&y.to_le_bytes());
                let mut code = [0xd9, 0xe8].repeat(8);
                code.extend([0xdd, 0xd8].repeat(8));
                code.extend([0x83, 0xc3, 1]);
                if mode == 0 {
                    code.extend([0xdd, 0x44, 0x24, 32, 0xdc, 0x44, 0x24, 48]);
                    code.extend([0xff, 0xc8, 0x75, 0xf8, 0xdd, 0x5c, 0x24, 40]);
                } else {
                    let start = code.len();
                    if mode == 2 {
                        // Select PC=24 or PC=53 from the iteration parity.
                        code.extend([0x89, 0xc1, 0x83, 0xe1, 1, 0xc1, 0xe1, 9, 0x83, 0xc9, 0x7f]);
                        code.extend([0x66, 0x89, 0x4c, 0x24, 6, 0xd9, 0x6c, 0x24, 6]);
                    }
                    code.extend([0xdd, 0x44, 0x24, 32, 0xdd, 0x44, 0x24, 48, 0xde]);
                    code.push(if mode == 2 { 0xc1 } else { 0xc9 });
                    code.extend([0xdd, 0x5c, 0x24, 40]);
                    code.extend([
                        0xf2, 0x0f, 0x10, 0x44, 0x24, 40, 0xf2, 0x0f, 0x11, 0x44, 0x24, 32,
                    ]);
                    if mode == 2 {
                        code.extend([0xff, 0xc0, 0x83, 0xf8, 11]);
                    } else {
                        code.extend([0xff, 0xc8]);
                    }
                    code.push(0x75);
                    code.push((start as isize - code.len() as isize - 1) as u8);
                }
                code.extend([0xdd, 0x37, 0x83, 0xd3, 0]);
                check(&t, &code);
            }
        }
    }

    // Seed sticky PE with 1/3 before a product loop or a sequence of
    // alternating-precision sums. Exercise both sides of the exponent
    // and significand guards and the midpoint fallback in UMULH.
    let mut inputs = Random(0xf67a_8bb6_c323_ad89);
    for j in 0..2048 {
        let mut t = Case::new();
        let product = j & 1 == 0;
        t.state.gpr[RAX] = 5;
        t.state.fpu_cw = 0x27f;
        let fraction = (1u64 << 52) - 1;
        let (x, y) = if product {
            let a = (1023 << 52) | (inputs.next() & fraction);
            let b = match j % 16 {
                0 => 1.5f64.to_bits(),
                2 => (1023 << 52) | (1 << 32),
                4 => 1f64.to_bits() + 1,
                6 => (1023 << 52) | (inputs.next() & fraction) >> 6,
                _ => (1022 << 52) | (inputs.next() & fraction),
            };
            (a, b)
        } else if j >= 1024 {
            // Either edge of the 26-bit sum proof, and the first
            // discarded fraction bit. Reverse the exponent gap too.
            let exp = [997, 998, 999, 1023, 1024, 1025][j / 2 % 6];
            let mask = fraction & (u64::MAX << 27);
            let a = (exp << 52) | (inputs.next() & mask);
            let b = (1024 << 52) | (inputs.next() & mask) | (((j as u64 >> 2) & 1) << 26);
            if j & 8 == 0 { (a, b) } else { (b, a) }
        } else {
            let exp = 960 + inputs.next() % 128;
            let gap = inputs.next() % 29;
            let mask = fraction & (u64::MAX << 27);
            let a = (exp << 52) | (inputs.next() & mask);
            let b = ((exp - gap) << 52) | (inputs.next() & mask);
            (a, b)
        };
        t.mem[512..520].copy_from_slice(&3f64.to_le_bytes());
        t.mem[3616..3624].copy_from_slice(&x.to_le_bytes());
        t.mem[3632..3640].copy_from_slice(&y.to_le_bytes());
        t.mem[3648..3650].copy_from_slice(&0x007fu16.to_le_bytes());
        t.mem[3650..3652].copy_from_slice(&0x027fu16.to_le_bytes());
        let mut code = [0xd9, 0xe8].repeat(8);
        code.extend([0xdd, 0xd8].repeat(7));
        code.extend([0xdc, 0x36, 0xdd, 0xd8]);
        let start = code.len();
        for slot in [64, 66] {
            if !product {
                code.extend([0xd9, 0x6c, 0x24, slot]);
            }
            code.extend([0xdd, 0x44, 0x24, 32, 0xdd, 0x44, 0x24, 48, 0xde]);
            code.push(if product { 0xc9 } else { 0xc1 });
            // A disjoint destination defeats the predicted product.
            // The first operand must come from the guest load.
            let dest = if product && j >= 1024 { 40 } else { 32 };
            code.extend([0xdd, 0x5c, 0x24, dest]);
            if product {
                break;
            }
        }
        code.extend([0xff, 0xc8, 0x75]);
        code.push((start as isize - code.len() as isize - 1) as u8);
        code.extend([0xdd, 0x37]);
        check(&t, &code);
    }

    // A single FLDCW inside a loop, or a conditional selection of a new
    // addend. Observe the popped aliases as well as the value in memory.
    // Exercise carry into the next binade, ties, a changed RC, an addend
    // replaced by the last sum, and invalidation on a non-grid operand.
    for j in 0..2048 {
        let mut t = Case::new();
        let control = j & 1 == 0;
        t.state.gpr[RAX] = 6;
        t.state.fpu_cw = if j & 8 == 0 { 0x27f } else { 0x37f };
        let exp = 1020 + inputs.next() % 5;
        let low = if control { 27 } else { 32 };
        let mask = ((1u64 << 52) - 1) & (u64::MAX << low);
        let x = exp << 52
            | if j & 16 == 0 {
                inputs.next() & mask
            } else {
                mask
            };
        let y = match (j >> 5) & 7 {
            0 => (exp - 24) << 52,
            1 => (exp - 25) << 52,
            2 => (exp - 18) << 52,
            3 => (exp - 19) << 52 | (inputs.next() & mask),
            4 => (exp - 4) << 52,
            5 => (exp - 5) << 52 | 1 << (low - 1),
            6 => 998 << 52 | (inputs.next() & mask),
            _ => (exp - 7) << 52 | (inputs.next() & mask),
        };
        t.mem[512..520].copy_from_slice(&3f64.to_le_bytes());
        t.mem[3616..3624].copy_from_slice(&x.to_le_bytes());
        t.mem[3632..3640].copy_from_slice(&y.to_le_bytes());
        let mut code = [0xd9, 0xe8].repeat(8);
        if control {
            code.extend([0xdd, 0xd8].repeat(7));
            code.extend([0xdc, 0x36, 0xdd, 0xd8]); // seed PE
        } else {
            code.extend([0xdd, 0xd8].repeat(8));
            t.state.xmm[0][0] = y;
            t.state.xmm[1][0] = [y + (1 << 52), 1, 0x7ff8_1111_2222_3333, y | 1 << 63][j / 256 % 4];
        }
        let start = code.len();
        if control {
            let shift = [9, 9, 10, 8][j / 256 % 4];
            code.extend([
                0x89, 0xc1, 0x83, 0xe1, 1, 0xc1, 0xe1, shift, 0x83, 0xc9, 0x7f,
            ]);
            code.extend([0x66, 0x89, 0x4c, 0x24, 64, 0xd9, 0x6c, 0x24, 64]);
        } else {
            code.extend([
                0x66, 0x0f, 0x28, 0xd0, 0xa8, 1, 0x74, 4, 0x66, 0x0f, 0x28, 0xd1,
            ]);
            code.extend([0xf2, 0x0f, 0x11, 0x54, 0x24, 48]);
        }
        code.extend([0xdd, 0x44, 0x24, 32, 0xdd, 0x44, 0x24, 48, 0xde, 0xc1]);
        let dest = [32, 32, 40, 48][j / 2 % 4];
        code.extend([0xdd, 0x5c, 0x24, dest, 0xff, 0xc8, 0x75]);
        code.push((start as isize - code.len() as isize - 1) as u8);
        code.extend([0xdd, 0x37]);
        check(&t, &code);
    }

    // A standalone pair can take the compact exact route. Cross the
    // exponent and low-bit boundaries in both operands. FNSAVE exposes
    // the physical payloads left by the pop, including the second FLD.
    for j in 0..256 {
        let mut t = Case::new();
        t.state.fpu_cw = [0x27f, 0x37f][j % 2] | ((j as u16 >> 1 & 3) << 10);
        let exp = [999, 1000, 1031, 1032];
        let mask = ((1u64 << 52) - 1) & (u64::MAX << 32);
        let x = (exp[j / 8 % 4] << 52) | (inputs.next() & mask);
        let y = (exp[j / 32 % 4] << 52) | (inputs.next() & mask);
        let (x, y) = if j < 128 {
            (x, y)
        } else if j & 1 == 0 {
            (x | (1 << 31), y)
        } else {
            (x, y | (1 << 31))
        };
        t.mem[3616..3624].copy_from_slice(&x.to_le_bytes());
        t.mem[3632..3640].copy_from_slice(&y.to_le_bytes());
        let mut code = [0xd9, 0xe8].repeat(8);
        code.extend([0xdd, 0xd8].repeat(8));
        code.extend([0xdd, 0x44, 0x24, 32, 0xdd, 0x44, 0x24, 48, 0xde, 0xc1]);
        code.extend([0xdd, 0x5c, 0x24, 40, 0xdd, 0x37]);
        check(&t, &code);
    }

    // Check loop-carried x87 reuse including both miss points. Initialise
    // every physical slot so FNSAVE can check even the stale MMX aliases.
    let mut loop_add = |cw: u16, x: u64, y: u64, dest: u8, depth: usize, square: bool| {
        let mut t = Case::new();
        t.state.fpu_cw = cw;
        t.state.gpr[RAX] = if dest == 64 { 0xffff_fffb } else { 5 };
        t.mem[3616..3624].copy_from_slice(&x.to_le_bytes());
        t.mem[3632..3640].copy_from_slice(&y.to_le_bytes());
        let mut code = [0xd9, 0xe8].repeat(8);
        code.extend([0xdd, 0xd8].repeat(8 - depth));
        t.state.gpr[RBX] = if y & 1 == 0 { u32::MAX as u64 } else { 0 };
        code.extend([0x83, 0xc3, 1]); // ADD EBX,1 before the sole loop entry
        let start = code.len();
        code.extend([0xdd, 0x44, 0x24, 32, 0xdd, 0x44, 0x24, 48, 0xde, 0xc1]);
        if square {
            code.extend([0xd9, 0xc0, 0xde, 0xc9, 0xd9, 0xfa]);
        }
        code.extend([0xdd, 0x5c, 0x24, 40]);
        code.extend([
            0xf2, 0x0f, 0x10, 0x44, 0x24, 40, 0xf2, 0x0f, 0x11, 0x44, 0x24, dest,
        ]);
        code.extend([0xff, if dest == 64 { 0xc0 } else { 0xc8 }, 0x75]);
        code.push((start as isize - code.len() as isize - 1) as u8);
        code.extend([0xdd, 0x37, 0x83, 0xd3, 0]); // FNSAVE and ADC EBX,0
        check(&t, &code);
    };
    for cw in [0x7f, 0x27f, 0x37f, 0x77f, 0xb7f, 0xf7f, 0x37b] {
        for (x, y) in [
            (1.25f64.to_bits(), 963u64 << 52),
            (1.25f64.to_bits(), 0.0625f64.to_bits()),
            (1.25f64.to_bits(), 0.0625f64.to_bits() + 1),
            (1.875f64.to_bits(), 0.03125f64.to_bits()),
            (1.25f64.to_bits(), 998u64 << 52),
            (1.25f64.to_bits(), 1),
            (1.25f64.to_bits(), 1 | 1 << 63),
            (1.25f64.to_bits(), 723u64 << 52),
            (1.25f64.to_bits(), 0.1f64.to_bits()),
            ((-1.25f64).to_bits(), 0.1f64.to_bits()),
            (1, 3),
            (0, 1),
            (1, 0),
            (1 << 63, 1 << 63),
            (f64::MAX.to_bits(), f64::MAX.to_bits()),
            (0x7ff0000000000001, 1),
            (f64::INFINITY.to_bits(), f64::NEG_INFINITY.to_bits()),
        ] {
            for (dest, depth) in [(32, 0), (48, 0), (64, 0), (32, 1), (48, 7)] {
                loop_add(cw, x, y, dest, depth, false);
                loop_add(cw, x, y, dest, depth, true);
            }
        }
    }

    // Vary signs, gap, parity and destination exponent. Odd multiples
    // of half a binary64 ulp exercise ties in both FADDP and FSTP.
    let mut random = Random(0x61ee8203e86dc57);
    for pc in [0x27f, 0x37f] {
        for mode in [0, 0x400, 0x800, 0xc00] {
            for j in 0u64..192 {
                let exp = match j % 8 {
                    0 => 1,
                    1 => 54,
                    2 => 2046,
                    _ => 100 + random.next() % 1900,
                };
                let fraction = match (j / 8) % 4 {
                    0 => j & 1,
                    1 => (1 << 52) - 1 - (j & 1),
                    _ => random.next() & ((1 << 52) - 1),
                };
                let x = exp << 52 | fraction | (random.next() & (1 << 63));
                let gap = match j % 6 {
                    0 | 1 => 52,
                    2 => 53,
                    3 => 54,
                    _ => random.next() % 67,
                };
                let mant = if j % 6 <= 1 {
                    1 << 51
                } else {
                    random.next() & ((1 << 52) - 1)
                };
                let y = exp.saturating_sub(gap) << 52 | mant | (random.next() & (1 << 63));
                loop_add(pc | mode, x, y, 32, 0, false);
                loop_add(
                    pc | mode,
                    x & i64::MAX as u64,
                    y & i64::MAX as u64,
                    32,
                    0,
                    true,
                );
            }
        }
    }
    t = Case::new();
    let mut random = Random(0x57289bc77);
    t.state.fpu_cw = 0x37f;
    t.mem[528..536].copy_from_slice(&3.0f64.to_le_bytes());
    for j in 0..512 {
        let exponent = 600 + random.next() % 900;
        let mut raw = || random.next() & ((1 << 52) - 1);
        let x = exponent << 52 | raw();
        let y = (exponent - (j % 66)) << 52 | raw();
        t.mem[3616..3624].copy_from_slice(&x.to_le_bytes());
        t.mem[3632..3640].copy_from_slice(&y.to_le_bytes());
        for square in [false, true] {
            let mut code = vec![
                0xd9, 0xe8, 0xdc, 0x76, 16, 0xdd, 0x1f, 0xdd, 0x44, 0x24, 32, 0xdd, 0x44, 0x24, 48,
                0xde, 0xc1,
            ];
            if square {
                code.extend([0xd9, 0xc0, 0xde, 0xc9, 0xd9, 0xfa]);
            }
            code.extend([0xdd, 0x5c, 0x24, 40]);
            check(&t, &code);
            if !square {
                for cw in [0x37f, 0x77f, 0xb7f, 0xf7f] {
                    t.state.fpu_cw = cw;
                    if cw != 0x37f {
                        check(&t, &code);
                    }
                    // PC=53 rounds directly at the destination precision.
                    t.state.fpu_cw = cw & !0x100;
                    check(&t, &code);
                    t.state.fpu_cw = cw;
                    // Exercise all four sign pairs and both rounding steps.
                    t.mem[3623] ^= 0x80;
                    check(&t, &code);
                    t.mem[3639] ^= 0x80;
                    check(&t, &code);
                    t.mem[3623] ^= 0x80;
                    check(&t, &code);
                    t.mem[3639] ^= 0x80;
                }
                t.state.fpu_cw = 0x37f;
            }
        }
    }
    for (cw, p) in [(0x7f, 24), (0x27f, 53)] {
        t.state.fpu_cw = cw;
        for x in [
            1.25f64,
            1.0 + 2.0f64.powi(1 - p),
            2.0f64.powi(900),
            2.0f64.powi(-900),
        ] {
            t.mem[3616..3624].copy_from_slice(&x.to_le_bytes());
            for exp in [-1022, -300, -p - 1, -p, 1 - p, 900, 1022, 1023] {
                for extra in [0, 1, (1u64 << 52) - 1] {
                    let y = 2.0f64.powi(exp).to_bits() + extra;
                    t.mem[3632..3640].copy_from_slice(&y.to_le_bytes());
                    check(
                        &t,
                        &[
                            0xd9, 0xe8, 0xdc, 0x76, 16, 0xdd, 0x1f, 0xdd, 0x44, 0x24, 32, 0xdd,
                            0x44, 0x24, 48, 0xde, 0xc1, 0xdd, 0x5c, 0x24, 40,
                        ],
                    );
                }
            }
        }
    }
    for pc in [0, 2, 3] {
        for rc in 0..4 {
            t.state.fpu_cw = 0x7f | pc << 8 | rc << 10;
            t.mem[512..520].copy_from_slice(&0x8000_0000_0000_0001u64.to_le_bytes());
            t.mem[520..522].copy_from_slice(&0x3fffu16.to_le_bytes());
            t.mem[528..536].copy_from_slice(&3.0f64.to_le_bytes());
            t.mem[536..538].copy_from_slice(&0x37fu16.to_le_bytes());
            t.mem[552..562]
                .copy_from_slice(&[0x12, 0x34, 0x56, 0x78, 0x90, 0x12, 0x34, 0x56, 0x78, 0x80]);
            for seq in [
                &[0xdb, 0x2e][..],
                &[0xdf, 0x66, 40, 0xdf, 0x37], // fbld; fbstp
                &[0xd9, 0xeb, 0xdf, 0x37],
                &[0xdf, 0x2e, 0xdf, 0x37],
                &[0xdb, 0x2e, 0xdb, 0x3f],
                &[0xdf, 0x2e, 0xdf, 0x3f],
                &[0xdf, 0x2e, 0xd9, 0xe0, 0xdb, 0x3f],
                &[0xd9, 0xeb, 0xd9, 0xec, 0xd9, 0xed, 0xd9, 0xe9, 0xd9, 0xea],
                &[0xd9, 0xee, 0xd9, 0xe8, 0xd9, 0xc9],
                &[0xd9, 0xe8, 0xd9, 0xee, 0xde, 0xf9],
                &[0xd9, 0xe8, 0xd9, 0xe8, 0xde, 0xd9],
                &[0xd9, 0xe8, 0xd9, 0xee, 0xdf, 0xf1],
                &[0xdb, 0x2e, 0xdc, 0x76, 16, 0xd9, 0xfa, 0xd9, 0x17],
                &[0xdb, 0x2e, 0xdc, 0x76, 16, 0xd9, 0x6e, 24, 0xdc, 0x4e, 16],
                &[0xdb, 0x2e, 0xdc, 0x76, 16, 0xdf, 0x1f],
                &[0xdb, 0x2e, 0xdc, 0x76, 16, 0xdd, 0x1f],
                &[
                    0xd9, 0xe8, 0xd9, 0xe8, 0xd9, 0xe8, 0xd9, 0xe8, 0xd9, 0xe8, 0xd9, 0xe8, 0xd9,
                    0xe8, 0xd9, 0xe8, 0xd9, 0xe8,
                ],
                &[0xd9, 0xfa],
                &[0xd9, 0xee, 0xd9, 0xe8, 0xda, 0xc1],
                &[0xdb, 0x2e, 0xd9, 0xf4],
                &[0xd9, 0xee, 0xd9, 0xf4],
                &[0xd9, 0xee, 0xd9, 0xe5],
                &[0xd9, 0xe8, 0xd9, 0xe0, 0xd9, 0xe5],
                &[0xd9, 0xeb, 0xd9, 0xe8, 0xd9, 0xfd],
                &[0xd9, 0xe8, 0xde, 0x56, 16],
                &[0xd9, 0xe8, 0xdf, 0xc0],
            ] {
                check(&t, seq)
            }
            for x in [0.6f64, 1.5, 2.5, 7.0, -7.0, 21.5, 1e19, 1e20, 1e64, 1e300] {
                t.mem[544..552].copy_from_slice(&x.to_le_bytes());
                for op in [0xf5, 0xf8, 0xfd] {
                    check(&t, &[0xdd, 0x46, 16, 0xdd, 0x46, 32, 0xd9, op]);
                }
            }
            for v in [
                1.25f64,
                0.0,
                -0.0,
                -1.25,
                1.1,
                1e300,
                1e-310,
                f64::INFINITY,
                f64::NAN,
                f64::from_bits(0x7ff0000000000001),
            ] {
                t.mem[3616..3624].copy_from_slice(&v.to_le_bytes());
                t.mem[3632..3640].copy_from_slice(&(1.0f64 / 8192.0).to_le_bytes());
                check(
                    &t,
                    &[
                        0xdd, 0x44, 0x24, 32, 0xdd, 0x44, 0x24, 48, 0xde, 0xc1, 0xd9, 0xc0, 0xde,
                        0xc9, 0xd9, 0xfa, 0xdd, 0x5c, 0x24, 40,
                    ],
                );
                for op in [0xc1, 0xc9] {
                    for step in [-1.25f64, 1.25, 0.1, 2.0f64.powi(-60), 2.0f64.powi(-25)] {
                        t.mem[3632..3640].copy_from_slice(&step.to_le_bytes());
                        let code = [
                            0xd9, 0xe8, 0xdc, 0x76, 16, 0xdd, 0x1f, // 1/3 makes PE sticky
                            0xdd, 0x44, 0x24, 32, 0xdd, 0x44, 0x24, 48, 0xde, op, 0xdd, 0x5c, 0x24,
                            40,
                        ];
                        check(&t, &code);
                        check(&t, &code[7..]);
                    }
                }
            }
        }
    }
}

fn wide_division(o: &mut Oracle) {
    let mut t = Case::new().flags(ARITH_MASK);
    let mut random = Random(0xe9d1051a);
    for divisor in [
        3,
        7,
        0x10001,
        0x7fffffff,
        0x80000000,
        0xffffffff,
        0x100000000,
        0x100000001,
        (1 << 48) - 1,
        1 << 48,
        (1 << 48) + 1,
        (1 << 63) - 1,
    ] {
        for _ in 0..16 {
            t.state.gpr[RCX] = divisor;
            t.state.gpr[RDX] = 1 + random.next() % (divisor - 1);
            t.state.gpr[RAX] = random.next();
            o.check(&t, &[0x48, 0xf7, 0xf1]);
            let n = ((t.state.gpr[RDX] as i128) << 64) | t.state.gpr[RAX] as i128;
            for v in [n / 2, -(n / 2)] {
                t.state.gpr[RAX] = v as u64;
                t.state.gpr[RDX] = (v >> 64) as u64;
                for d in [divisor, divisor.wrapping_neg()] {
                    t.state.gpr[RCX] = d;
                    o.check(&t, &[0x48, 0xf7, 0xf9]);
                }
            }
        }
    }
    // Exercise the 65th remainder bit and the maximum unsigned quotient.
    for divisor in [1u64 << 63, 0xe4a8_3f55_ad12_7b17, u64::MAX] {
        t.state.gpr[RCX] = divisor;
        for high in [1, divisor / 2, divisor - 1] {
            t.state.gpr[RDX] = high;
            for low in [0, 1, random.next(), u64::MAX] {
                t.state.gpr[RAX] = low;
                o.check(&t, &[0x48, 0xf7, 0xf1]);
            }
        }
    }
}

fn fploop_reductions(o: &mut Oracle) {
    // Hardware-guarded speculative FP loops: exercise f64 dot product and
    // f32 scalar+packed N-body-shaped loops across normal runs, subnormal
    // inputs (IDC), subnormal outputs (UFC), quiet/signaling NaNs, overflow,
    // pre-existing MXCSR flags, and MXCSR modes.
    let mut dot_code = vec![
        0xf2, 0x0f, 0x10, 0x0c, 0xc3, // movsd xmm1, [rbx+rax*8]
        0xf2, 0x0f, 0x59, 0x0c, 0xc2, // mulsd xmm1, [rdx+rax*8]
        0xf2, 0x0f, 0x58, 0xc1, // addsd xmm0, xmm1
        0x48, 0x83, 0xc0, 0x01, // add rax, 1
        0x48, 0x39, 0xc8, // cmp rax, rcx
        0x0f, 0x85,
    ];
    let dot_rel = -(dot_code.len() as i32) - 4;
    dot_code.extend(dot_rel.to_le_bytes());

    let mut nbody_code = vec![
        0xf3, 0x41, 0x0f, 0x10, 0x3c, 0x03, // movss xmm7, [r11+rax]
        0xf3, 0x45, 0x0f, 0x10, 0x0c, 0x13, // movss xmm9, [r11+rdx]
        0xf3, 0x45, 0x0f, 0x10, 0x04, 0x0b, // movss xmm8, [r11+rcx]
        0xf3, 0x0f, 0x5c, 0xfc, // subss xmm7, xmm4
        0x45, 0x0f, 0x14, 0xc1, // unpcklps xmm8, xmm9
        0x44, 0x0f, 0x5c, 0xc5, // subps xmm8, xmm5
        0x45, 0x0f, 0x28, 0xc8, // movaps xmm9, xmm8
        0xf3, 0x45, 0x0f, 0x59, 0xc8, // mulss xmm9, xmm8
        0x44, 0x0f, 0x28, 0xd7, // movaps xmm10, xmm7
        0xf3, 0x44, 0x0f, 0x59, 0xd7, // mulss xmm10, xmm7
        0x45, 0x0f, 0x28, 0xd8, // movaps xmm11, xmm8
        0xf3, 0x45, 0x0f, 0x58, 0xd1, // addss xmm10, xmm9
        0x45, 0x0f, 0xc6, 0xd8, 0x55, // shufps xmm11, xmm8, 0x55
        0xf3, 0x45, 0x0f, 0x59, 0xdb, // mulss xmm11, xmm11
        0xf3, 0x45, 0x0f, 0x58, 0xda, // addss xmm11, xmm10
        0xf3, 0x44, 0x0f, 0x58, 0xd8, // addss xmm11, xmm0
        0x45, 0x0f, 0x57, 0xc9, // xorps xmm9, xmm9
        0xf3, 0x45, 0x0f, 0x51, 0xcb, // sqrtss xmm9, xmm11
        0xf3, 0x47, 0x0f, 0x10, 0x14, 0x03, // movss xmm10, [r11+r8]
        0xf3, 0x44, 0x0f, 0x59, 0xd1, // mulss xmm10, xmm1
        0xf3, 0x45, 0x0f, 0x59, 0xcb, // mulss xmm9, xmm11
        0xf3, 0x45, 0x0f, 0x5e, 0xd1, // divss xmm10, xmm9
        0xf3, 0x41, 0x0f, 0x59, 0xfa, // mulss xmm7, xmm10
        0x45, 0x0f, 0xc6, 0xd2, 0x00, // shufps xmm10, xmm10, 0x00
        0xf3, 0x0f, 0x58, 0xf7, // addss xmm6, xmm7
        0x45, 0x0f, 0x59, 0xd0, // mulps xmm10, xmm8
        0x41, 0x0f, 0x58, 0xda, // addps xmm3, xmm10
        0x49, 0x83, 0xc3, 0x04, // add r11, 4
        0x49, 0x83, 0xfb, 0x40, // cmp r11, 64
        0x0f, 0x85,
    ];
    let nbody_rel = -(nbody_code.len() as i32) - 4;
    nbody_code.extend(nbody_rel.to_le_bytes());

    let special64 = [
        1.0f64.to_bits(),
        1u64, // subnormal (IDC)
        0x0010_0000_0000_0000u64, // min normal * 0.5 -> subnormal (UFC)
        0x7ff8_1234_5678_9abcu64, // qNaN
        0x7ff0_0000_0000_0001u64, // sNaN (IOC)
        0x7fefffffffffffffu64, // overflow
    ];
    for mode in 0..16u32 {
        let mx = 0x1f80 | ((mode & 3) << 13) | (((mode >> 2) & 1) << 15) | (((mode >> 3) & 1) << 6);
        for (idx_s, &val) in special64.iter().enumerate() {
            let mut t = Case::new();
            t.state.mxcsr = mx | if idx_s == 0 { 4 } else { 0 };
            t.state.gpr[RAX] = 0;
            t.state.gpr[RCX] = 16;
            t.state.gpr[RBX] = DATA + 256;
            t.state.gpr[RDX] = DATA + 512;
            t.state.xmm[0] = [0.25f64.to_bits(), 0x0123_4567_89ab_cdefu64];
            for k in 0..16usize {
                let a = (1.25 + k as f64 * 0.125).to_bits();
                let b = (0.5 + (k & 3) as f64 * 0.25).to_bits();
                t.mem[256 + k * 8..264 + k * 8].copy_from_slice(&a.to_le_bytes());
                t.mem[512 + k * 8..520 + k * 8].copy_from_slice(&b.to_le_bytes());
            }
            t.mem[256 + 9 * 8..264 + 9 * 8].copy_from_slice(&val.to_le_bytes());
            if idx_s == 2 {
                t.mem[512 + 9 * 8..520 + 9 * 8].copy_from_slice(&0.5f64.to_bits().to_le_bytes());
            }
            o.check(&t, &dot_code);
        }
    }
    // Exercise N-body scalar+packed loop across all 4 rounding modes (DAZ=0, FTZ=0/1),
    // injecting special values into px (consumed by scalar subss) to test fast-path
    // commit as well as IDC, UFC, qNaN, sNaN and overflow rollback paths.
    let special32 = [
        1.0f32.to_bits(),
        1u32, // subnormal in px -> IDC rollback
        0x0080_0000u32, // min normal in mass -> UFC rollback
        0x7fc0_1234u32, // qNaN in px -> exit NaN check rollback
        0x7f80_0001u32, // sNaN in px -> IOC rollback
        0x7f7f_ffffu32, // max normal -> overflow
    ];
    for mode in 0..8u32 {
        let mx = 0x1f80 | ((mode & 3) << 13) | (((mode >> 2) & 1) << 15);
        for (idx_s, &val) in special32.iter().enumerate() {
            let mut t = Case::new();
            t.state.mxcsr = mx;
            t.state.gpr[R11] = 0;
            t.state.gpr[RAX] = DATA + 256;
            t.state.gpr[RCX] = DATA + 384;
            t.state.gpr[RDX] = DATA + 512;
            t.state.gpr[R8] = DATA + 640;
            t.state.xmm[0] = [u64::from(0.01f32.to_bits()), 0];
            t.state.xmm[1] = [u64::from(0.25f32.to_bits()), 0];
            t.state.xmm[3] = [0, 0];
            t.state.xmm[4] = [u64::from(0.75f32.to_bits()), 0];
            t.state.xmm[5] = [
                u64::from(0.25f32.to_bits()) | (u64::from(0.5f32.to_bits()) << 32),
                0,
            ];
            t.state.xmm[6] = [0, 0xdead_beef_1234_5678u64];
            for k in 0..16usize {
                let px = (1.5 + k as f32 * 0.125).to_bits();
                let py = (-1.25 + k as f32 * 0.25).to_bits();
                let pz = (0.5 + k as f32 * 0.0625).to_bits();
                let m = (0.75 + (k & 3) as f32 * 0.125).to_bits();
                t.mem[256 + k * 4..260 + k * 4].copy_from_slice(&px.to_le_bytes());
                t.mem[384 + k * 4..388 + k * 4].copy_from_slice(&py.to_le_bytes());
                t.mem[512 + k * 4..516 + k * 4].copy_from_slice(&pz.to_le_bytes());
                t.mem[640 + k * 4..644 + k * 4].copy_from_slice(&m.to_le_bytes());
            }
            let base = if idx_s == 2 { 640 } else { 256 };
            t.mem[base + 11 * 4..base + 12 * 4].copy_from_slice(&val.to_le_bytes());
            o.check(&t, &nbody_code);
        }
    }
}

fn fp_widen_differential(o: &mut Oracle) {
    // 1. General FP32 element-wise map: y[i] = sqrt(a[i]*a[i] + b[i]*b[i]) / c[i]
    //    Tests non-multiple trip counts, subnormals, signed zero, NaN, sNaN, overflow,
    //    underflow, overlapping pointers, upper-lane XMM preservation, and page-end safety.
    let mut map32 = Vec::new();
    map32.extend([0xf3, 0x0f, 0x10, 0x04, 0x83]); // movss xmm0, [rbx+rax*4]
    map32.extend([0xf3, 0x0f, 0x59, 0xc0]); // mulss xmm0, xmm0
    map32.extend([0xf3, 0x0f, 0x10, 0x0c, 0x81]); // movss xmm1, [rcx+rax*4]
    map32.extend([0xf3, 0x0f, 0x59, 0xc9]); // mulss xmm1, xmm1
    map32.extend([0xf3, 0x0f, 0x58, 0xc1]); // addss xmm0, xmm1
    map32.extend([0xf3, 0x0f, 0x51, 0xc0]); // sqrtss xmm0, xmm0
    map32.extend([0xf3, 0x0f, 0x5e, 0x04, 0x82]); // divss xmm0, [rdx+rax*4]
    map32.extend([0xf3, 0x0f, 0x11, 0x04, 0x86]); // movss [rsi+rax*4], xmm0
    map32.extend([0x48, 0x83, 0xc0, 0x01]); // add rax, 1
    map32.extend([0x48, 0x39, 0xf8]); // cmp rax, rdi
    map32.extend([0x0f, 0x85]);
    map32.extend((-(map32.len() as i32) - 4).to_le_bytes());

    let edge_f32s: &[u32] = &[
        1.5f32.to_bits(),
        0.0f32.to_bits(),
        (-0.0f32).to_bits(),
        1u32,                 // smallest positive subnormal
        0x8000_0001u32,       // smallest negative subnormal
        0x0040_0000u32,       // mid subnormal
        f32::MAX.to_bits(),   // overflow to +Inf
        f32::MIN_POSITIVE.to_bits(), // underflow to subnormal
        0x7fc0_1234u32,       // +qNaN with payload
        0xffc0_5678u32,       // -qNaN with payload
        0x7f80_0001u32,       // sNaN
        f32::INFINITY.to_bits(),
        f32::NEG_INFINITY.to_bits(),
    ];

    // Trip counts (including non-multiples of 4) and overlapping pointer configs.
    for &(n, dst_off, mx) in &[
        (1usize, 768usize, 0x1f80u32),
        (3, 768, 0x1f80),
        (4, 768, 0x1f80),
        (5, 768, 0x1f80),
        (7, 768, 0x1f80),
        (13, 768, 0x1f80),
        (17, 768, 0x1f80),
        (13, 256, 0x1f80),     // exact RMW (dst == a)
        (13, 260, 0x1f80),     // overlapping forward (dst == a + 4)
        (13, 252, 0x1f80),     // overlapping backward (dst == a - 4)
        (13, 768, 0x7f80),     // round-toward-zero MXCSR (must skip widening)
        (13, 768, 0x9f80),     // FTZ=1 MXCSR (must skip widening)
    ] {
        let mut t = Case::new();
        t.state.mxcsr = mx;
        t.state.gpr[RAX] = 0;
        t.state.gpr[RDI] = n as u64;
        t.state.gpr[RBX] = DATA + 256;
        t.state.gpr[RCX] = DATA + 400;
        t.state.gpr[RDX] = DATA + 544;
        t.state.gpr[RSI] = DATA + dst_off as u64;
        // Pre-populate upper lanes of XMMs with canaries to verify 128-bit preservation.
        for r in 0..14 {
            t.state.xmm[r] = [
                0x3f80_0000_bf80_0000u64 ^ (r as u64 * 0x0101_0000_0000),
                0xdead_beef_cafe_0000u64 | r as u64,
            ];
        }
        for k in 0..n {
            let a = (1.25f32 + k as f32 * 0.375).to_bits();
            let b = (-0.75f32 + k as f32 * 0.25).to_bits();
            let c = (2.0f32 + (k & 3) as f32 * 0.5).to_bits();
            t.mem[256 + k * 4..260 + k * 4].copy_from_slice(&a.to_le_bytes());
            t.mem[400 + k * 4..404 + k * 4].copy_from_slice(&b.to_le_bytes());
            t.mem[544 + k * 4..548 + k * 4].copy_from_slice(&c.to_le_bytes());
        }
        o.check(&t, &map32);
    }

    // Special IEEE-754 edge values injected mid-array (slot 6, inside widened chunk!).
    for &bits in edge_f32s {
        let mut t = Case::new();
        t.state.mxcsr = 0x1f80;
        t.state.gpr[RAX] = 0;
        t.state.gpr[RDI] = 14;
        t.state.gpr[RBX] = DATA + 256;
        t.state.gpr[RCX] = DATA + 400;
        t.state.gpr[RDX] = DATA + 544;
        t.state.gpr[RSI] = DATA + 768;
        for k in 0..14usize {
            let a = (1.0f32 + k as f32 * 0.25).to_bits();
            let b = (0.5f32 + k as f32 * 0.125).to_bits();
            let c = (1.5f32 + (k & 3) as f32 * 0.25).to_bits();
            t.mem[256 + k * 4..260 + k * 4].copy_from_slice(&a.to_le_bytes());
            t.mem[400 + k * 4..404 + k * 4].copy_from_slice(&b.to_le_bytes());
            t.mem[544 + k * 4..548 + k * 4].copy_from_slice(&c.to_le_bytes());
        }
        t.mem[256 + 6 * 4..260 + 6 * 4].copy_from_slice(&bits.to_le_bytes());
        t.mem[544 + 6 * 4..548 + 6 * 4].copy_from_slice(&bits.to_le_bytes()); // tests 0/0, Inf/Inf, NaN/NaN
        o.check(&t, &map32);
    }

    // Hardware-enforced 4 KiB page-end boundary test: output array ends EXACTLY at DATA + 4096!
    {
        let n = 13usize;
        let end_base = PAGE - n * 4;
        let mut t = Case::new();
        t.state.mxcsr = 0x1f80;
        t.state.gpr[RAX] = 0;
        t.state.gpr[RDI] = n as u64;
        t.state.gpr[RBX] = DATA + 256;
        t.state.gpr[RCX] = DATA + 400;
        t.state.gpr[RDX] = DATA + 544;
        t.state.gpr[RSI] = DATA + end_base as u64;
        for k in 0..n {
            t.mem[256 + k * 4..260 + k * 4].copy_from_slice(&(1.5f32 + k as f32).to_bits().to_le_bytes());
            t.mem[400 + k * 4..404 + k * 4].copy_from_slice(&(0.5f32 + k as f32).to_bits().to_le_bytes());
            t.mem[544 + k * 4..548 + k * 4].copy_from_slice(&(2.0f32).to_bits().to_le_bytes());
        }
        o.check(&t, &map32);
    }

    // 2. General FP64 3x-unrolled matmul inner loop (strict non-FMA, including FMA counterexample!):
    //    (1 + 2^-27) * (1 - 2^-27) + (-1.0) MUST yield 0.0 (two roundings), NOT -2^-54 (FMA)!
    let mut mm64 = Vec::new();
    for d in [-16i8, -8i8, 0i8] {
        mm64.extend([0xf2, 0x0f, 0x10, 0x4c, 0xc3, d as u8]); // movsd xmm1, [rbx+rax*8+d]
        mm64.extend([0xf2, 0x0f, 0x59, 0xc8]); // mulsd xmm1, xmm0
        mm64.extend([0xf2, 0x0f, 0x58, 0x4c, 0xc1, d as u8]); // addsd xmm1, [rcx+rax*8+d]
        mm64.extend([0xf2, 0x0f, 0x11, 0x4c, 0xc1, d as u8]); // movsd [rcx+rax*8+d], xmm1
    }
    mm64.extend([0x48, 0x83, 0xc0, 0x03]); // add rax, 3
    mm64.extend([0x48, 0x83, 0xf8, 18]); // cmp rax, 18
    mm64.extend([0x0f, 0x85]);
    mm64.extend((-(mm64.len() as i32) - 4).to_le_bytes());

    for &(c_off, special_idx, special_val) in &[
        (1024usize, None, 0u64),
        (1024, Some(7), 0x7ff8_0000_0000_1234u64), // +qNaN mid-batch
        (1024, Some(8), 0x7ff0_0000_0000_0001u64), // sNaN mid-batch
        (1024, Some(9), 1u64),                     // min f64 subnormal
        (1024, Some(10), 0x8000_0000_0000_0000u64), // -0.0
        (256 + 16, None, 0),                       // overlapping alias (c == b + 16)
    ] {
        let mut t = Case::new();
        t.state.mxcsr = 0x1f80;
        t.state.gpr[RAX] = 0;
        t.state.gpr[RBX] = DATA + 256 + 16; // disp -16 starts at DATA + 256
        t.state.gpr[RCX] = DATA + c_off as u64 + 16;
        // Exact FMA contraction witness: aik = 1 + 2^-27, b = 1 - 2^-27, c = -1.0
        let aik = 1.0f64 + f64::from_bits(0x3e40_0000_0000_0000); // 1 + 2^-27
        let b_wit = 1.0f64 - f64::from_bits(0x3e40_0000_0000_0000); // 1 - 2^-27
        t.state.xmm[0] = [aik.to_bits(), 0x1122_3344_5566_7788u64];
        t.state.xmm[1] = [0, 0xdead_beef_0000_0001u64];
        for k in 0..18usize {
            let bv = if k == 5 { b_wit.to_bits() } else { (0.5 + k as f64 * 0.125).to_bits() };
            let cv = if k == 5 { (-1.0f64).to_bits() } else { (-0.25 + k as f64 * 0.0625).to_bits() };
            t.mem[256 + k * 8..264 + k * 8].copy_from_slice(&bv.to_le_bytes());
            if c_off == 1024 {
                t.mem[c_off + k * 8..c_off + k * 8 + 8].copy_from_slice(&cv.to_le_bytes());
            }
        }
        if let Some(si) = special_idx {
            t.mem[256 + si * 8..264 + si * 8].copy_from_slice(&special_val.to_le_bytes());
        }
        o.check(&t, &mm64);
    }

    // 3. Strict non-reassociated FP64 ordered dot product: sum += a[i] * b[i]
    //    Includes cancellation values where left-to-right order differs from tree reduction!
    let mut dot64 = Vec::new();
    dot64.extend([0xf2, 0x0f, 0x10, 0x0c, 0xc3]); // movsd xmm1, [rbx+rax*8]
    dot64.extend([0xf2, 0x0f, 0x59, 0x0c, 0xc2]); // mulsd xmm1, [rdx+rax*8]
    dot64.extend([0xf2, 0x0f, 0x58, 0xc1]); // addsd xmm0, xmm1
    dot64.extend([0x48, 0x83, 0xc0, 0x01]); // add rax, 1
    dot64.extend([0x48, 0x39, 0xc8]); // cmp rax, rcx
    dot64.extend([0x0f, 0x85]);
    dot64.extend((-(dot64.len() as i32) - 4).to_le_bytes());

    for &(n, init_acc) in &[
        (11usize, (-0.0f64).to_bits()),
        (12, 1e16f64.to_bits()), // non-associative cancellation witness!
        (12, 0x7ff8_0000_0000_abcd), // pre-loop NaN accumulator
    ] {
        let mut t = Case::new();
        t.state.mxcsr = 0x1f80;
        t.state.gpr[RAX] = 0;
        t.state.gpr[RCX] = n as u64;
        t.state.gpr[RBX] = DATA + 256;
        t.state.gpr[RDX] = DATA + 512;
        t.state.xmm[0] = [init_acc, 0xfeed_face_1234_5678u64];
        t.state.xmm[1] = [0, 0x9988_7766_5544_3322u64];
        let vals = [1e16f64, 1.0, -1e16, 1.0, 0.25, -0.25, 1e-16, 1e16, -1e16, 3.5, -0.0, 0.125];
        for k in 0..n {
            t.mem[256 + k * 8..264 + k * 8].copy_from_slice(&vals[k].to_bits().to_le_bytes());
            t.mem[512 + k * 8..520 + k * 8].copy_from_slice(&1.0f64.to_bits().to_le_bytes());
        }
        o.check(&t, &dot64);
    }

    // 4. Full bench_fp32_scalar_nbody exact inner loop (4-wide NEON + strict ordered reduction)
    let mut nbody_code = Vec::from([
        0xf3, 0x41, 0x0f, 0x10, 0x3c, 0x03, 0xf3, 0x45, 0x0f, 0x10, 0x0c, 0x13, 0xf3, 0x45, 0x0f,
        0x10, 0x04, 0x0b, 0xf3, 0x0f, 0x5c, 0xfc, 0x45, 0x0f, 0x14, 0xc1, 0x44, 0x0f, 0x5c, 0xc5,
        0x45, 0x0f, 0x28, 0xc8, 0xf3, 0x45, 0x0f, 0x59, 0xc8, 0x44, 0x0f, 0x28, 0xd7, 0xf3, 0x44,
        0x0f, 0x59, 0xd7, 0x45, 0x0f, 0x28, 0xd8, 0xf3, 0x45, 0x0f, 0x58, 0xd1, 0x45, 0x0f, 0xc6,
        0xd8, 0x55, 0xf3, 0x45, 0x0f, 0x59, 0xdb, 0xf3, 0x45, 0x0f, 0x58, 0xda, 0xf3, 0x44, 0x0f,
        0x58, 0xd8, 0x45, 0x0f, 0x57, 0xc9, 0xf3, 0x45, 0x0f, 0x51, 0xcb, 0xf3, 0x47, 0x0f, 0x10,
        0x14, 0x03, 0xf3, 0x44, 0x0f, 0x59, 0xd1, 0xf3, 0x45, 0x0f, 0x59, 0xcb, 0xf3, 0x45, 0x0f,
        0x5e, 0xd1, 0xf3, 0x41, 0x0f, 0x59, 0xfa, 0x45, 0x0f, 0xc6, 0xd2, 0x00, 0xf3, 0x0f, 0x58,
        0xf7, 0x45, 0x0f, 0x59, 0xd0, 0x41, 0x0f, 0x58, 0xda, 0x49, 0x83, 0xc3, 0x04, 0x49, 0x81,
        0xfb, 0x44, 0x00, 0x00, 0x00, // cmp r11, 68 (17 elements -> non-multiple of 4!)
        0x0f, 0x85, 0x6e, 0xff, 0xff, 0xff,
    ]);
    let _ = &mut nbody_code;
    for &(slot, val, dt_val) in &[
        (0usize, 1.5f32.to_bits(), 0.015625f32.to_bits()),
        (9, 1u32, 0.015625f32.to_bits()),                  // subnormal px[9]
        (10, 0x7fc0_1234u32, 0.015625f32.to_bits()),       // qNaN px[10]
        (11, 0x7f80_0001u32, 0.015625f32.to_bits()),       // sNaN px[11]
        (12, f32::INFINITY.to_bits(), 0.015625f32.to_bits()), // Inf px[12]
        // P0 #1: negative dt produces negative finite `inv` -> mulps upper lanes = (-finite)*(+0.0) = -0.0!
        (0, 1.5f32.to_bits(), (-0.015625f32).to_bits()),
        // P0 #1: -0.0 dt -> (-0.0)*(+0.0) = -0.0 in upper lanes!
        (0, 1.5f32.to_bits(), (-0.0f32).to_bits()),
    ] {
        let mut t = Case::new();
        t.state.mxcsr = 0x1f80;
        t.state.gpr[R11] = 0;
        t.state.gpr[RAX] = DATA + 256;
        t.state.gpr[RCX] = DATA + 384;
        t.state.gpr[RDX] = DATA + 512;
        t.state.gpr[R8] = DATA + 640;
        t.state.xmm[0] = [u64::from(0.25f32.to_bits()), 0];
        t.state.xmm[1] = [u64::from(dt_val), 0];
        t.state.xmm[3] = [0, 0];
        t.state.xmm[4] = [u64::from(0.75f32.to_bits()), 0];
        t.state.xmm[5] = [
            u64::from(0.25f32.to_bits()) | (u64::from(0.5f32.to_bits()) << 32),
            0,
        ];
        t.state.xmm[6] = [0, 0xdead_beef_1234_5678u64];
        for k in 0..17usize {
            let px = (1.5 + k as f32 * 0.125).to_bits();
            let py = (-1.25 + k as f32 * 0.25).to_bits();
            let pz = (0.5 + k as f32 * 0.0625).to_bits();
            let m = (0.75 + (k & 3) as f32 * 0.125).to_bits();
            t.mem[256 + k * 4..260 + k * 4].copy_from_slice(&px.to_le_bytes());
            t.mem[384 + k * 4..388 + k * 4].copy_from_slice(&py.to_le_bytes());
            t.mem[512 + k * 4..516 + k * 4].copy_from_slice(&pz.to_le_bytes());
            t.mem[640 + k * 4..644 + k * 4].copy_from_slice(&m.to_le_bytes());
        }
        t.mem[256 + slot * 4..260 + slot * 4].copy_from_slice(&val.to_le_bytes());
        o.check(&t, &nbody_code);
    }

    // 5. P0 #2a: Pure-reduction mulps where `LoadStream` carries `qNaN` in `shufps $0x00`
    //    multiplied by `[y, z, +0.0, +0.0]`: upper lanes 2..3 MUST produce qNaN (not +0.0!).
    let mut mulps_qnan = Vec::new();
    mulps_qnan.extend([0xf3, 0x0f, 0x10, 0x0c, 0x83]); // movss xmm1, [rbx+rax*4]
    mulps_qnan.extend([0xf3, 0x0f, 0x10, 0x14, 0x81]); // movss xmm2, [rcx+rax*4]
    mulps_qnan.extend([0x0f, 0x14, 0xca]); // unpcklps xmm1, xmm2 -> [a, b, 0, 0]
    mulps_qnan.extend([0xf3, 0x0f, 0x10, 0x1c, 0x82]); // movss xmm3, [rdx+rax*4]
    mulps_qnan.extend([0x0f, 0xc6, 0xdb, 0x00]); // shufps xmm3, xmm3, 0x00 -> [c, c, c, c]
    mulps_qnan.extend([0x0f, 0x59, 0xcb]); // mulps xmm1, xmm3 -> [a*c, b*c, 0*c, 0*c]
    mulps_qnan.extend([0x0f, 0x58, 0xc1]); // addps xmm0, xmm1
    mulps_qnan.extend([0x48, 0x83, 0xc0, 0x01]);
    mulps_qnan.extend([0x48, 0x83, 0xf8, 12]);
    mulps_qnan.extend([0x0f, 0x85]);
    mulps_qnan.extend((-(mulps_qnan.len() as i32) - 4).to_le_bytes());

    for &c_val in &[
        0x7fc0_2468u32,           // +qNaN (does NOT set IOC on fsub!)
        (-2.5f32).to_bits(),      // negative finite -> (-2.5)*(+0.0) = -0.0 in upper lanes!
        (-0.0f32).to_bits(),      // -0.0 -> (-0.0)*(+0.0) = -0.0 in upper lanes!
        f32::INFINITY.to_bits(),  // +Inf -> Inf*(+0.0) = -qNaN
    ] {
        let mut t = Case::new();
        t.state.mxcsr = 0x1f80;
        t.state.gpr[RAX] = 0;
        t.state.gpr[RBX] = DATA + 256;
        t.state.gpr[RCX] = DATA + 384;
        t.state.gpr[RDX] = DATA + 512;
        t.state.xmm[0] = [0, 0];
        for k in 0..12usize {
            t.mem[256 + k * 4..260 + k * 4].copy_from_slice(&(1.0f32 + k as f32).to_bits().to_le_bytes());
            t.mem[384 + k * 4..388 + k * 4].copy_from_slice(&(2.0f32 + k as f32).to_bits().to_le_bytes());
            t.mem[512 + k * 4..516 + k * 4].copy_from_slice(&(0.5f32).to_bits().to_le_bytes());
        }
        t.mem[512 + 7 * 4..516 + 7 * 4].copy_from_slice(&c_val.to_le_bytes());
        o.check(&t, &mulps_qnan);
    }

    // 6. P0 #2b: Multi-slice (`vecs_per_batch > 1`, `unroll = 3` f32) store loop with `mulps`
    //    upper lanes `[0*c, 0*c]` tested with Inf, qNaN, and negative finite mid-batch!
    let mut unroll3_mulps = Vec::new();
    for d in [0i8, 4i8, 8i8] {
        unroll3_mulps.extend([0xf3, 0x0f, 0x10, 0x4c, 0x83, d as u8]); // movss xmm1, [rbx+rax*4+d]
        unroll3_mulps.extend([0xf3, 0x0f, 0x10, 0x54, 0x81, d as u8]); // movss xmm2, [rcx+rax*4+d]
        unroll3_mulps.extend([0x0f, 0x14, 0xca]); // unpcklps xmm1, xmm2
        unroll3_mulps.extend([0xf3, 0x0f, 0x10, 0x5c, 0x82, d as u8]); // movss xmm3, [rdx+rax*4+d]
        unroll3_mulps.extend([0x0f, 0xc6, 0xdb, 0x00]); // shufps xmm3, xmm3, 0x00
        unroll3_mulps.extend([0x0f, 0x59, 0xcb]); // mulps xmm1, xmm3
        unroll3_mulps.extend([0xf3, 0x0f, 0x11, 0x4c, 0x86, d as u8]); // movss [rsi+rax*4+d], xmm1
    }
    unroll3_mulps.extend([0x48, 0x83, 0xc0, 0x03]); // add rax, 3
    unroll3_mulps.extend([0x48, 0x83, 0xf8, 24]); // cmp rax, 24
    unroll3_mulps.extend([0x0f, 0x85]);
    unroll3_mulps.extend((-(unroll3_mulps.len() as i32) - 4).to_le_bytes());

    for &c_val in &[
        0.5f32.to_bits(),
        f32::INFINITY.to_bits(),
        0x7fc0_1357u32,
        (-3.0f32).to_bits(),
    ] {
        let mut t = Case::new();
        t.state.mxcsr = 0x1f80;
        t.state.gpr[RAX] = 0;
        t.state.gpr[RBX] = DATA + 256;
        t.state.gpr[RCX] = DATA + 384;
        t.state.gpr[RDX] = DATA + 512;
        t.state.gpr[RSI] = DATA + 640;
        for k in 0..24usize {
            t.mem[256 + k * 4..260 + k * 4].copy_from_slice(&(1.0f32 + k as f32 * 0.25).to_bits().to_le_bytes());
            t.mem[384 + k * 4..388 + k * 4].copy_from_slice(&(0.5f32 + k as f32 * 0.125).to_bits().to_le_bytes());
            t.mem[512 + k * 4..516 + k * 4].copy_from_slice(&(0.75f32).to_bits().to_le_bytes());
        }
        t.mem[512 + 11 * 4..516 + 11 * 4].copy_from_slice(&c_val.to_le_bytes());
        o.check(&t, &unroll3_mulps);
    }

    // 7. P0 #5: Intra-iteration RAW when stream `os` (rbx) is read BEFORE AND AFTER store to
    //    `ws` (rcx), and caller aliases `rcx == rbx` (`last_read_order > first_write_order`!).
    let mut raw_alias = Vec::new();
    raw_alias.extend([0xf3, 0x0f, 0x10, 0x04, 0x83]); // movss xmm0, [rbx+rax*4] (read 1: order 0)
    raw_alias.extend([0xf3, 0x0f, 0x58, 0xc2]); // addss xmm0, xmm2
    raw_alias.extend([0xf3, 0x0f, 0x11, 0x04, 0x81]); // movss [rcx+rax*4], xmm0 (write: order 2)
    raw_alias.extend([0xf3, 0x0f, 0x10, 0x0c, 0x83]); // movss xmm1, [rbx+rax*4] (read 2: order 3 > 2!)
    raw_alias.extend([0xf3, 0x0f, 0x59, 0xc9]); // mulss xmm1, xmm1
    raw_alias.extend([0xf3, 0x0f, 0x11, 0x0c, 0x82]); // movss [rdx+rax*4], xmm1
    raw_alias.extend([0x48, 0x83, 0xc0, 0x01]);
    raw_alias.extend([0x48, 0x83, 0xf8, 12]);
    raw_alias.extend([0x0f, 0x85]);
    raw_alias.extend((-(raw_alias.len() as i32) - 4).to_le_bytes());

    {
        let mut t = Case::new();
        t.state.mxcsr = 0x1f80;
        t.state.gpr[RAX] = 0;
        t.state.gpr[RBX] = DATA + 256;
        t.state.gpr[RCX] = DATA + 256; // ALIASED rcx == rbx! Must NOT allow equal pointers!
        t.state.gpr[RDX] = DATA + 512;
        t.state.xmm[2] = [u64::from(10.0f32.to_bits()), 0];
        for k in 0..12usize {
            t.mem[256 + k * 4..260 + k * 4].copy_from_slice(&(1.0f32 + k as f32).to_bits().to_le_bytes());
        }
        o.check(&t, &raw_alias);
    }
}

fn fx_images(o: &mut Oracle) {
    // Restore a deliberately different x87/MXCSR/XMM image and save it
    // elsewhere. Check both encodings, every TOP and sparse physical tags.
    for rex in [false, true] {
        for top in 0..8u16 {
            for tags in [0, 1, 0x55, 0x81, 0xff] {
                let mut t = Case::new();
                let src = &mut t.mem[512..1024];
                src[..32].fill(0);
                src[0..2].copy_from_slice(&0x077fu16.to_le_bytes());
                src[2..4].copy_from_slice(&((top << 11) | 0x20).to_le_bytes());
                src[4] = tags;
                src[24..28].copy_from_slice(&0x3f81u32.to_le_bytes());
                for (i, (sig, se)) in [
                    (0u64, 0u16),
                    (1 << 63, 0x3fff),
                    (1, 0),
                    (0, 0x8000),
                    (0x8000000000000001, 0xbfff),
                    (1 << 63, 0x7fff),
                    (0xc000000000000001, 0x7fff),
                    (0xf123456789abcdef, 0x3400),
                ]
                .into_iter()
                .enumerate()
                {
                    let base = 32 + i * 16;
                    src[base..base + 8].copy_from_slice(&sig.to_le_bytes());
                    src[base + 8..base + 10].copy_from_slice(&se.to_le_bytes());
                }
                let mut code = Vec::new();
                for op in [0x0e, 0x07] {
                    if rex {
                        code.push(0x48)
                    }
                    code.extend([0x0f, 0xae, op]);
                }
                // A subsequent add must honour the restored MXCSR rounding.
                code.extend([0xf2, 0x0f, 0x58, 0xc1]);
                let (want, mut mem) = native::capture(&code, t.state.clone(), t.mem, true);
                let (mut got, actual) = o.request(&t, &code);
                ignore_empty(&mut got, &want);
                // Host-specific MXCSR_MASK extension bits are not exposed by HEX.
                mem[1536 + 30..1536 + 32].fill(0);
                o.total += 1;
                if got != want || mem != actual {
                    o.failed += 1;
                    if o.failed <= 5 {
                        eprintln!(
                            "FX image rex={rex} TOP={top} tags={tags:#x} SW/TW {:x}/{:x} -> {:x}/{:x} MXCSR {:x}->{:x}, xmm {:?}, byte {:?}",
                            want.fpu_sw,
                            want.fpu_tw,
                            got.fpu_sw,
                            got.fpu_tw,
                            want.mxcsr,
                            got.mxcsr,
                            (0..16).find(|&i| want.xmm[i] != got.xmm[i]),
                            (0..PAGE)
                                .find(|&i| mem[i] != actual[i])
                                .map(|j| (j, mem[j], actual[j]))
                        );
                    }
                }
            }
        }
    }
}
