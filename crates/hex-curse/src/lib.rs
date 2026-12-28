#![cfg_attr(not(feature = "std"), no_std)]
//! CURSE — Compact Unwind, Recovery & SEH Engine.
//! Records compact host-PC -> guest-RIP side-tables for translated blocks so
//! `ResetToConsistentState` can reconstruct exact `AMD64_CONTEXT` on guest faults.

extern crate alloc;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct UnwindEntry {
    pub host_offset: u32,
    pub guest_rip: u64,
    pub guest_len: u8,
}

use alloc::{boxed::Box, vec::Vec};
use core::{
    ptr,
    sync::atomic::{AtomicPtr, Ordering},
};

// Blocks and JIT code share a process lifetime. Never take a lock or allocate
// while unwinding, even if a fault interrupted another registration.
static HEAD: AtomicPtr<Block> = AtomicPtr::new(ptr::null_mut());
struct Block {
    next: *mut Block,
    start: usize,
    end: usize,
    rip: u64,
    map: Box<[Point]>,
}
struct Point {
    host: u32,
    guest: u16,
    len: u8,
}

/// Register instruction boundaries before publishing the block to WARD.
/// Bytes before the first boundary belong to the native prologue.
pub fn register_block(
    host_start: usize,
    host_len: usize,
    guest_rip: u64,
    insn_map: &[UnwindEntry],
) -> bool {
    let Some(end) = host_start.checked_add(host_len) else {
        return false;
    };
    if insn_map.is_empty() {
        return false;
    }
    let mut map = Vec::with_capacity(insn_map.len());
    for entry in insn_map {
        let Ok(guest) = u16::try_from(entry.guest_rip.wrapping_sub(guest_rip)) else {
            return false;
        };
        if entry.host_offset as usize >= host_len
            || !(1..=15).contains(&entry.guest_len)
            || map
                .last()
                .is_some_and(|p: &Point| p.host > entry.host_offset)
        {
            return false;
        }
        map.push(Point {
            host: entry.host_offset,
            guest,
            len: entry.guest_len,
        });
    }
    let mut block = Box::new(Block {
        next: ptr::null_mut(),
        start: host_start,
        end,
        rip: guest_rip,
        map: map.into_boxed_slice(),
    });
    loop {
        block.next = HEAD.load(Ordering::Acquire);
        let raw = Box::into_raw(block);
        // SAFETY: only the publishing writer owns raw until the CAS succeeds.
        if HEAD
            .compare_exchange(
                unsafe { (*raw).next },
                raw,
                Ordering::Release,
                Ordering::Relaxed,
            )
            .is_ok()
        {
            return true;
        }
        block = unsafe { Box::from_raw(raw) };
    }
}

pub fn lookup_host_pc(host_pc: usize) -> Option<(u64, u8)> {
    let mut cursor = HEAD.load(Ordering::Acquire);
    // SAFETY: all nodes are immutable and retained after publication.
    while let Some(block) = unsafe { cursor.as_ref() } {
        if (block.start..block.end).contains(&host_pc) {
            let offset = host_pc - block.start;
            let i = block.map.partition_point(|p| p.host as usize <= offset);
            let point = &block.map[i.checked_sub(1)?];
            return Some((block.rip.wrapping_add(point.guest as u64), point.len));
        }
        cursor = block.next;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn instruction_boundaries_and_prologue() {
        let a = UnwindEntry {
            host_offset: 8,
            guest_rip: 100,
            guest_len: 5,
        };
        let b = UnwindEntry {
            host_offset: 16,
            guest_rip: 105,
            guest_len: 2,
        };
        assert!(!register_block(0x1000, 20, 100, &[b, a]));
        assert!(!register_block(usize::MAX, 20, 100, &[a]));
        assert!(register_block(0x1000, 20, 100, &[a, b]));
        assert_eq!(lookup_host_pc(0x1004), None);
        assert_eq!(lookup_host_pc(0x1008), Some((100, 5)));
        assert_eq!(lookup_host_pc(0x100f), Some((100, 5)));
        assert_eq!(lookup_host_pc(0x1010), Some((105, 2)));
        assert_eq!(lookup_host_pc(0x1014), None);
    }
}
