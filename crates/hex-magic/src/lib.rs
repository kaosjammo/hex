//! MAGIC — Machine-code AOT Generator & Install-time Compiler.
//! Parses Windows x86-64 PE `.pdata`/`.xdata` function tables for ahead-of-time
//! whole-function lifting and binary instruction profiling.

pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

mod decode;
mod image;
mod report;

pub use decode::{Category, Counts};
pub use image::{Profile, RuntimeFunction, runtime_functions, scan};

#[cfg(test)]
mod tests;
