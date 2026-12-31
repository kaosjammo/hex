# OMEN

Run from the HEX root on x86-64 Linux. Rebuild the worker whenever SPELL changes.

```bash
source scripts/env.sh
cargo check -p hex-spell --no-default-features
cargo build -p hex-omen --target aarch64-unknown-linux-gnu
cargo run -p hex-omen -- --verify-all
cargo test -p hex-omen --target aarch64-unknown-linux-gnu
```

The host executes trusted, generated snippets on the local CPU, including
POPCNT, TZCNT and LZCNT. The matching AArch64 worker runs under QEMU. Both
processes reserve the same scratch and code addresses. Only use the private
worker protocol with trusted input. The generated code has direct access to
the process address space.

Each request contains a little-endian 16-bit instruction byte count, the
instruction bytes, the 832-byte GuestState and a 4 KiB scratch image. The
reply is the resulting state and scratch image. The native trampoline
captures GPRs, XMM registers, RFLAGS and MXCSR. Landing pads record the
actual next RIP. The case specifies the dispatcher exit expected for each
control transfer. Only architecturally undefined RFLAGS bits are masked.
The host reports dispatcher contracts, including deliberate traps, separately
from native comparisons.

Set `OMEN_TRACE=1` for case numbers and instruction bytes, or
`OMEN_COVERAGE=1` to list decoded mnemonics. `OMEN_DUMP_CODE` can point to a
new file for a raw little-endian stream of the worker's AArch64 words.
The random suite uses a fixed xorshift64 seed so case numbers are reproducible.

The separate ARM64 test runs four threads against the same translated
LOCK XADD block. It checks both naturally aligned and misaligned operands.
An atomic operand spanning two aligned 16-byte regions exits as
`Unimplemented` before any memory update.
