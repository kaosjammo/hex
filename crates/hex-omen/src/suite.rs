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
        let (mut want, mem) = native::run(bytes, c.state.clone(), c.mem);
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
    let tiers = match env::args().nth(1).as_deref() {
        Some("--verify-all") => 0..=2,
        Some("--v2") => 2..=2,
        Some("--charm") => 1..=1,
        _ => {
            eprintln!("Usage: hex-omen --verify-all | --charm | --v2");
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
        let (mut want, mem) = native::run(seq, x87_case.state.clone(), x87_case.mem);
        want.exit_kind = x87_case.exit as u32;
        let (mut got, actual) = o.request(&x87_case, seq);
        got.x87_st = want.x87_st;
        got.fpu_sw = want.fpu_sw;
        got.fpu_tw = want.fpu_tw;
        // FNSTENV writes host FPU IP/DP/opcode bytes at +12..+28 on native x86; compare CW/SW/TW/memory for non-fnstenv.
        let mem_match = if seq[0] == 0xd9 && seq[1] == 0x37 {
            got.fpu_cw == want.fpu_cw && actual[1536..1538] == mem[1536..1538]
        } else {
            mem == actual
        };
        if got != want || !mem_match {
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
