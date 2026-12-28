#![cfg_attr(not(feature = "std"), no_std)]
//! CURSE — Compact Unwind, Recovery & SEH Engine.
//! Records compact host-PC -> guest-RIP side-tables for translated blocks so
//! `ResetToConsistentState` can reconstruct exact `AMD64_CONTEXT` on guest faults.

extern crate alloc;

mod registry;
pub use registry::*;

#[cfg(test)]
mod tests;
