//! OMEN compares native Linux x86-64 execution with AArch64 SPELL blocks and CHARM traces.
//! The worker protocol is private to this binary. Only feed it trusted vectors.
//! Both processes use the same virtual scratch addresses, including the stack.
use hex_state::GuestState;
use std::{
    io::{self, Read, Write},
    mem::size_of,
    ptr,
};

#[cfg(target_arch = "aarch64")]
mod boundaries;
#[cfg(target_arch = "x86_64")]
mod native;
#[cfg(target_arch = "x86_64")]
mod suite;

const DATA: u64 = 0x3000_0000;
const CODE: u64 = 0x3100_0000;
#[cfg(target_arch = "x86_64")]
const IP: u64 = CODE + 1024;
const ARENA: usize = 128 * 1024;
const PAGE: usize = 4096;
type Scratch = [u8; PAGE];

unsafe extern "C" {
    fn mmap(addr: *mut u8, len: usize, prot: i32, flags: i32, fd: i32, off: i64) -> *mut u8;
}
fn map(addr: u64, len: usize, prot: i32) {
    // MAP_PRIVATE | MAP_ANONYMOUS with a hint. Never overwrite an existing map.
    let p = unsafe { mmap(addr as *mut u8, len, prot, 0x22, -1, 0) };
    assert_eq!(
        p as u64,
        addr,
        "mmap at {addr:#x} failed: {}",
        io::Error::last_os_error()
    )
}
fn setup() {
    map(DATA, PAGE, 3);
    map(CODE, ARENA, 7)
}
// GuestState is repr(C), with explicit padding fields and only integers.
// The two little-endian workers are built against exactly the same layout.
const _: () = assert!(size_of::<GuestState>() == 832 && cfg!(target_endian = "little"));
fn write_state(out: &mut impl Write, s: &GuestState, mem: &Scratch) -> io::Result<()> {
    let bytes =
        unsafe { std::slice::from_raw_parts(ptr::from_ref(s).cast(), size_of::<GuestState>()) };
    out.write_all(bytes)?;
    out.write_all(mem)?;
    out.flush()
}
fn read_state(input: &mut impl Read) -> io::Result<(GuestState, Scratch)> {
    let mut s = GuestState::default();
    let mut mem = [0; PAGE];
    let bytes = unsafe {
        std::slice::from_raw_parts_mut(ptr::from_mut(&mut s).cast(), size_of::<GuestState>())
    };
    input.read_exact(bytes)?;
    input.read_exact(&mut mem)?;
    Ok((s, mem))
}
#[cfg(target_arch = "aarch64")]
fn main() -> io::Result<()> {
    if std::env::args().nth(1).as_deref() != Some("--arm64-worker") {
        eprintln!("Use --arm64-worker with the OMEN host on stdin");
        return Ok(());
    }
    setup();
    // Optional raw stream for independent disassembly of every emitted word.
    let mut dump = std::env::var_os("OMEN_DUMP_CODE")
        .map(std::fs::File::create_new)
        .transpose()?
        .map(io::BufWriter::new);
    let ibc = hex_charm::v2::Ibc::default();
    let mut input = io::stdin().lock();
    let mut out = io::stdout().lock();
    loop {
        let mut len = [0; 2];
        if input.read(&mut len[..1])? == 0 {
            return Ok(());
        }
        input.read_exact(&mut len[1..])?;
        let mut tier = [0];
        input.read_exact(&mut tier)?;
        let mut bytes = vec![0; u16::from_le_bytes(len) as usize];
        input.read_exact(&mut bytes)?;
        let (mut state, mut scratch) = read_state(&mut input)?;
        let start = state.rip;
        let mut blocks = std::collections::BTreeMap::new();
        let mut daz_active = (state.mxcsr & 0x40) != 0;
        let mut fp_exact = false;
        let mut words = 0u32;
        let mut steps = 0;
        // Count and dump each distinct entry once, even on a loop. SPELL
        // returns to this dispatcher at each branch, CHARM can stay in code.
        unsafe {
            ptr::copy_nonoverlapping(scratch.as_ptr(), DATA as *mut u8, PAGE);
        }
        if (3..=8).contains(&tier[0]) {
            words = boundaries::check(tier[0], &bytes, &mut state, &mut dump)?;
        }
        while let Some(rest) = bytes.get(state.rip.wrapping_sub(start) as usize..) {
            if rest.is_empty() {
                break;
            }
            if !daz_active && (state.mxcsr & 0x40) != 0 {
                daz_active = true;
                blocks.clear();
            }
            steps += 1;
            assert!(steps <= 1024, "runaway OMEN snippet");
            let code = match blocks.entry(state.rip) {
                std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
                std::collections::btree_map::Entry::Vacant(e) => {
                    let code = if tier[0] >= 2 {
                        let is_v2_opt = tier[0] == 2 || tier[0] == 11;
                        let cfg = hex_charm::CharmConfig {
                            dead_flags: tier[0] != 9,
                            trace_fusion: is_v2_opt,
                            has_lrcpc: is_v2_opt,
                            has_lrcpc2: is_v2_opt,
                            has_lse2: is_v2_opt,
                            has_crc32: is_v2_opt,
                            has_crypto: is_v2_opt,
                            escape_tso: is_v2_opt,
                            single_thread: tier[0] == 11,
                            fp_widen: tier[0] == 11,
                            daz_active,
                            fp_exact: fp_exact || daz_active,
                            ..Default::default()
                        };
                        hex_charm::v2::compile_block(state.rip, rest, cfg, tier[0] != 9).code
                    } else if tier[0] == 1 {
                        let cfg = hex_charm::CharmConfig {
                            escape_tso: true,
                            ..Default::default()
                        };
                        hex_charm::compile_block(state.rip, rest, cfg).code
                    } else {
                        hex_spell::compile_block(state.rip, rest).code
                    };
                    if let Some(out) = dump.as_mut() {
                        for word in &code {
                            out.write_all(&word.to_le_bytes())?
                        }
                    }
                    words += code.len() as u32;
                    e.insert(code)
                }
            };
            let size = code.len() * 4;
            assert!(size <= ARENA);
            // SAFETY: setup reserved both mappings, and the host sends only
            // bounded, internally generated snippets with valid addresses.
            unsafe {
                ptr::copy_nonoverlapping(code.as_ptr(), CODE as *mut u32, code.len());
                hex_ward::icache::flush(CODE as *const u8, size);
                let run: hex_state::BlockFn = std::mem::transmute(CODE as usize);
                if tier[0] >= 2 {
                    hex_charm::v2::hex_v2_enter(&mut state, CODE as usize, ibc.ptr(), 0)
                } else {
                    run(&mut state);
                }
            }
            if state.exit_kind == hex_state::ExitKind::FpDeopt as u32 {
                fp_exact = true;
                blocks.clear();
                continue;
            }
            if state.exit_kind != hex_state::ExitKind::Continue as u32 {
                break;
            }
        }
        unsafe {
            ptr::copy_nonoverlapping(DATA as *const u8, scratch.as_mut_ptr(), PAGE);
        }
        out.write_all(&words.to_le_bytes())?;
        write_state(&mut out, &state, &scratch)?
    }
}
#[cfg(target_arch = "x86_64")]
fn main() -> io::Result<()> {
    setup();
    suite::verify()
}

#[cfg(all(test, target_arch = "aarch64"))]
#[test]
fn contended_lock_xadd() {
    // Every worker must observe a different old value. This checks the
    // register result as well as the total and neighbouring bytes.
    setup();
    let bytes = [0xf0, 0x48, 0x0f, 0xc1, 0x06];
    let spell = hex_spell::compile_block(0x1000, &bytes);
    let v2 = hex_charm::v2::compile_block(0x1000, &bytes, Default::default(), false);
    assert_eq!(spell.exit_kind, hex_state::ExitKind::Continue);
    assert_eq!(v2.exit_kind, hex_state::ExitKind::Continue);
    for (code, persistent) in [(&spell.code, false), (&v2.code, true)] {
        let run: hex_state::BlockFn = unsafe {
            assert!(code.len() * 4 <= ARENA);
            ptr::copy_nonoverlapping(code.as_ptr(), CODE as *mut u32, code.len());
            hex_ward::icache::flush(CODE as *const u8, code.len() * 4);
            std::mem::transmute(CODE as usize)
        };
        for offset in [0, 3] {
            let addr = DATA + offset;
            unsafe {
                ptr::write_bytes(DATA as *mut u8, 0x55, 16);
                ptr::write_unaligned(addr as *mut u64, 0)
            }
            let gate = std::sync::Barrier::new(4);
            let mut seen = std::thread::scope(|scope| {
                let handles: Vec<_> = (0..4)
                    .map(|_| {
                        scope.spawn(|| {
                            // The entry shim writes lazy flags and return-stack
                            // state into the header preceding this thread's IBC.
                            let ibc = hex_charm::v2::Ibc::default();
                            let mut s = GuestState::default();
                            s.gpr[hex_state::RSI] = addr;
                            gate.wait();
                            (0..2048)
                                .map(|_| {
                                    s.gpr[hex_state::RAX] = 1;
                                    // The shared mapping is accessed only by generated atomic
                                    // operations until all workers have joined.
                                    unsafe {
                                        if persistent {
                                            hex_charm::v2::hex_v2_enter(
                                                &mut s,
                                                CODE as usize,
                                                ibc.ptr(),
                                                0,
                                            );
                                        } else {
                                            run(&mut s)
                                        }
                                    }
                                    assert_eq!(s.exit_kind, 0);
                                    s.gpr[hex_state::RAX]
                                })
                                .collect::<Vec<_>>()
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .flat_map(|h| h.join().unwrap())
                    .collect::<Vec<_>>()
            });
            seen.sort_unstable();
            assert!(seen.into_iter().eq(0..8192));
            let mut expected = [0x55; 16];
            expected[offset as usize..offset as usize + 8].copy_from_slice(&8192u64.to_le_bytes());
            assert_eq!(unsafe { ptr::read(DATA as *const [u8; 16]) }, expected);
        }
    }
}

#[cfg(all(test, target_arch = "aarch64"))]
#[test]
fn chained_charm_blocks() {
    // Separate mapping from the contended atomic test, which may run in parallel.
    const CHAIN: u64 = CODE + 2 * ARENA as u64;
    map(CHAIN, ARENA, 7);
    let mut first = hex_charm::compile_block(
        0x1000,
        &[0x48, 0x01, 0xd8, 0x48, 0x01, 0xd8, 0x75, 0x20],
        Default::default(),
    );
    assert_ne!(first.pins[hex_state::RAX], 0);
    let taken = first
        .link_sites
        .iter()
        .find(|l| l.target_rip == 0x1028)
        .unwrap();
    let at = taken.host_offset as usize / 4;
    let next = hex_charm::compile_block(
        taken.target_rip,
        &[0x48, 0x01, 0xc1, 0x48, 0x01, 0xc1],
        Default::default(),
    );
    assert_eq!(first.code[at], 0xd65f03c0);
    first.code[at] = 0x14000000 | (first.code.len() - at) as u32;
    first.code.extend(next.code);
    let run: hex_state::BlockFn = unsafe {
        assert!(first.code.len() * 4 <= ARENA);
        ptr::copy_nonoverlapping(first.code.as_ptr(), CHAIN as *mut u32, first.code.len());
        hex_ward::icache::flush(CHAIN as *const u8, first.code.len() * 4);
        std::mem::transmute(CHAIN as usize)
    };
    for (b, ip) in [(0, 0x1008), (3, 0x102e)] {
        let mut s = GuestState::default();
        s.gpr[hex_state::RBX] = b;
        unsafe { run(&mut s) };
        assert_eq!(s.rip, ip);
        assert_eq!(s.gpr[hex_state::RAX], 2 * b);
        assert_eq!(s.gpr[hex_state::RCX], 4 * b);
        assert_eq!(s.exit_kind, 0);
    }
}
