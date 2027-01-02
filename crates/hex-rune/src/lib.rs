#![cfg_attr(all(target_arch = "arm64ec", not(feature = "std")), no_std)]
//! RUNE — Register-mapped Unified Native Execution.
//! Implements the Wine ARM64EC CPU emulator ABI (`hex.dll`), bridging
//! `ExitToX64`, `RetToEntryThunk`, `DispatchJump`, `BeginSimulation`,
//! `ResetToConsistentState`, and the 17 typed `ntdll` emulator callbacks.

extern crate alloc;

pub use hex_state::GuestState;

#[cfg(any(test, target_arch = "arm64ec"))]
mod config;
#[cfg(any(test, target_arch = "arm64ec"))]
mod context;
#[cfg(any(test, target_arch = "arm64ec"))]
mod cpu;
#[cfg(any(test, target_arch = "arm64ec"))]
mod crt_inline;
#[cfg(any(test, target_arch = "arm64ec"))]
mod grimoire_v2;
#[cfg(any(test, target_arch = "arm64ec"))]
mod jit_map;
#[cfg(any(test, target_arch = "arm64ec"))]
mod runtime_arena;
#[cfg(any(test, target_arch = "arm64ec"))]
mod tso_guard;
#[cfg(target_arch = "arm64ec")]
#[macro_use]
mod runtime;
#[cfg(any(test, target_arch = "arm64ec"))]
mod continuation;
#[cfg(target_arch = "arm64ec")]
mod dispatch;
#[cfg(target_arch = "arm64ec")]
mod hot;
#[cfg(target_arch = "arm64ec")]
mod pack;
#[cfg(target_arch = "arm64ec")]
mod profile;
#[cfg(target_arch = "arm64ec")]
mod wine;
