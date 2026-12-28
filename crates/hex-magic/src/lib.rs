#![cfg_attr(not(feature = "std"), no_std)]
//! MAGIC — Machine-code AOT Generator & Install-time Compiler.
//! Parses Windows x86-64 PE `.pdata`/`.xdata` function tables for ahead-of-time
//! whole-function lifting and binary instruction profiling.

extern crate alloc;

#[cfg(feature = "std")]
pub mod aot;
pub mod grimoire;

pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(feature = "std")]
mod decode;
#[cfg(feature = "std")]
mod image;
#[cfg(feature = "std")]
mod report;

#[cfg(feature = "std")]
pub use decode::{Category, Counts};
#[cfg(feature = "std")]
pub use image::{Profile, RuntimeFunction, runtime_functions, scan};

#[cfg(all(test, feature = "std"))]
mod tests;
