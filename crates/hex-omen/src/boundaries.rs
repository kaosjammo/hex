//! Real WARD publication, patching, invalidation and inline probes. No
//! dispatcher is allowed between the expected entry and exit of each span.
use super::*;
use hex_charm::{
    CharmConfig,
    v2::{self, Ibc},
};
use hex_state::ExitKind;
use hex_ward::{self as ward, CompiledEntry};

fn dump(words: &[u32], out: &mut Option<io::BufWriter<std::fs::File>>) -> io::Result<()> {
    if let Some(out) = out {
        for w in words {
            out.write_all(&w.to_le_bytes())?
        }
    }
    Ok(())
}
fn install(
    ip: u64,
    bytes: &[u8],
    out: &mut Option<io::BufWriter<std::fs::File>>,
) -> io::Result<CompiledEntry> {
    let ticket = ward::lookup(ip).unwrap_err();
    let mut b = v2::compile_block(
        ip,
        bytes,
        CharmConfig {
            trace_fusion: false,
            ..Default::default()
        },
        true,
    );
    assert_eq!(b.unimplemented_rip, None);
    b.code.insert(0, 0xd503201f);
    dump(&b.code, out)?;
    let links: Vec<_> = b
        .link_sites
        .iter()
        .map(|l| (l.host_offset + 4, l.target_rip))
        .collect();
    let e = CompiledEntry {
        guest_rip: ip,
        guest_len: b.guest_len,
        host_start: ward::emit(&b.code).unwrap(),
        host_len: b.code.len() * 4,
        instructions: b.insn_map.len(),
    };
    assert!(unsafe { ward::publish_v2(e, ticket, b.guest_ranges, &links, true) });
    Ok(e)
}
fn run(s: &mut GuestState, c: &Ibc) {
    let e = ward::lookup(s.rip).unwrap();
    unsafe { v2::hex_v2_enter(s, e.host_start + 4, c.ptr(), 0) }
}
fn snapshot(
    entries: &[CompiledEntry],
    out: &mut Option<io::BufWriter<std::fs::File>>,
) -> io::Result<()> {
    for e in entries {
        // All ranges are held under one guard. No concurrent publishers.
        dump(
            unsafe { std::slice::from_raw_parts(e.host_start as *const u32, e.host_len / 4) },
            out,
        )?
    }
    Ok(())
}
pub fn check(
    mode: u8,
    bytes: &[u8],
    s: &mut GuestState,
    out: &mut Option<io::BufWriter<std::fs::File>>,
) -> io::Result<u32> {
    ward::flush_and_reclaim();
    let guard = ward::enter_jit();
    let mut ibc = Ibc::default();
    ibc.sync(guard.epoch(), ward::generation());
    let start = s.rip;
    let end = start + bytes.len() as u64;
    let mut entries = Vec::new();
    let mut pos = 0;
    let patches = ward::stats().chains_patched;
    while pos < bytes.len() {
        let e = install(start + pos as u64, &bytes[pos..], out)?;
        pos += e.guest_len;
        ibc.fill(e.guest_rip, e.host_start);
        entries.push(e);
    }
    snapshot(&entries, out)?;
    // +5 and +7 alias a slot. Only the continuation needs an IBC entry.
    if mode == 4 {
        ibc.fill(start + 5, entries[1].host_start);
    }
    if mode == 3 {
        assert!(entries.len() >= 12 && ward::stats().chains_patched - patches >= 11);
        dump(&v2::count_entry(0x123456789abc), out)?;
    }
    // JMP [RSI] through a same-slot collision, then SMC revocation both
    // before and after the thread observes the generation change.
    let target = start + 4;
    if mode == 6 || mode == 7 {
        let dest = ward::lookup(target).unwrap();
        if mode == 6 {
            // Fill BOTH ways of the 2-way IBC set with colliding keys so `target` misses IBC.
            let other1 = target ^ (1 << 28);
            let other2 = target ^ (1 << 29);
            assert_eq!(v2::index(target), v2::index(other1));
            assert_eq!(v2::index(target), v2::index(other2));
            ibc.fill(other1, entries[1].host_start);
            ibc.fill(other2, entries[1].host_start);
        } else {
            let mut stale = bytes[4..].to_vec();
            stale[1] ^= 1;
            ward::invalidate_range(target + 1, 1);
            let prev = install(target, &stale, out)?;
            ibc.fill(target, prev.host_start);
            let mut warm = s.clone();
            run(&mut warm, &ibc);
            assert_eq!(warm.gpr[0], stale[1] as u64);
            ward::invalidate_range(target + 1, 1);
            snapshot(&[prev, entries[1]], out)?;
            let mut revoked = s.clone();
            run(&mut revoked, &ibc);
            assert_eq!(
                (revoked.rip, revoked.gpr[0], revoked.exit_kind),
                (target, s.gpr[0], 0)
            );
            // The second entry is a direct JMP to the same revoked target.
            revoked.rip = start + 2;
            run(&mut revoked, &ibc);
            assert_eq!((revoked.rip, revoked.gpr[0]), (target, s.gpr[0]));
            ibc.sync(guard.epoch(), ward::generation());
            let fresh = install(target, &bytes[4..], out)?;
            assert_ne!(fresh.host_start, dest.host_start);
            snapshot(&[fresh, entries[1]], out)?;
        }
        run(s, &ibc);
        assert_eq!(
            (s.rip, s.exit_kind),
            (target, ExitKind::IndirectJump as u32)
        );
        ibc.fill(target, ward::lookup(target).unwrap().host_start);
    }
    if mode == 8 {
        // Cold indirect call, with the guest return address already pushed.
        ibc.sync(guard.epoch(), ward::generation().wrapping_add(1));
        run(s, &ibc);
        assert_eq!((s.rip, s.exit_kind), (start + 4, ExitKind::Call as u32));
        ibc.fill(start + 2, entries[1].host_start);
    }
    run(s, &ibc);
    assert_eq!(s.rip, end, "unexpected dispatcher exit in suite {mode}");
    Ok(entries.iter().map(|e| e.host_len as u32 / 4).sum())
}
