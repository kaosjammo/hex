#![cfg_attr(not(feature = "std"), no_std)]
//! CHARM — Cross-block Hot-trace Adaptive Recompiler & Memory-elider.
//! Tier 1 profile-guided hot-trace optimizer and escape-aware TSO elider.

extern crate alloc;
