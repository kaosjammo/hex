//! OMEN compares native Linux x86-64 execution with AArch64 SPELL blocks.
//! The worker protocol is private to this binary. Only feed it trusted vectors.
//! Both processes use the same virtual scratch addresses, including the stack.
use hex_state::GuestState;
use std::{
    io::{self, Read, Write},
    mem::size_of,
    ptr,
};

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
const _: () = assert!(size_of::<GuestState>() == 768 && cfg!(target_endian = "little"));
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
    let mut input = io::stdin().lock();
    let mut out = io::stdout().lock();
    loop {
        let mut len = [0; 2];
        if input.read(&mut len[..1])? == 0 {
            return Ok(());
        }
        input.read_exact(&mut len[1..])?;
        let mut bytes = vec![0; u16::from_le_bytes(len) as usize];
        input.read_exact(&mut bytes)?;
        let (mut state, mut scratch) = read_state(&mut input)?;
        let block = hex_spell::compile_block(state.rip, &bytes);
        if let Some(out) = dump.as_mut() {
            for word in &block.code {
                out.write_all(&word.to_le_bytes())?
            }
        }
        let size = block.code.len() * 4;
        assert!(size <= ARENA);
        // SAFETY: setup reserved both mappings, and the host sends only our
        // bounded, internally generated snippets with valid guest addresses.
        unsafe {
            ptr::copy_nonoverlapping(scratch.as_ptr(), DATA as *mut u8, PAGE);
            ptr::copy_nonoverlapping(block.code.as_ptr(), CODE as *mut u32, block.code.len());
            hex_ward::icache::flush(CODE as *const u8, size);
            let run: hex_state::BlockFn = std::mem::transmute(CODE as usize);
            run(&mut state);
            ptr::copy_nonoverlapping(DATA as *const u8, scratch.as_mut_ptr(), PAGE);
        }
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
    let block = hex_spell::compile_block(0x1000, &[0xf0, 0x48, 0x0f, 0xc1, 0x06]);
    assert_eq!(block.exit_kind, hex_state::ExitKind::Continue);
    let run: hex_state::BlockFn = unsafe {
        assert!(block.code.len() * 4 <= ARENA);
        ptr::copy_nonoverlapping(block.code.as_ptr(), CODE as *mut u32, block.code.len());
        hex_ward::icache::flush(CODE as *const u8, block.code.len() * 4);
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
                        let mut s = GuestState::default();
                        s.gpr[hex_state::RSI] = addr;
                        gate.wait();
                        (0..2048)
                            .map(|_| {
                                s.gpr[hex_state::RAX] = 1;
                                // The shared mapping is accessed only by generated atomic
                                // operations until all workers have joined.
                                unsafe { run(&mut s) }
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
