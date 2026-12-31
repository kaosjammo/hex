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
captures GPRs, XMM registers, RFLAGS and MXCSR. The x87 cases also compare
the control, status and physical tag words and the ten bytes of each live
register. Ordinary tests ignore empty payloads. The FNSAVE tests also
inspect popped slots after initialising the full register file. The x87
cases check the last opcode, pointers and selectors from the native
environment. Twelve FX metadata cases cover both encodings and both
settings of the exception summary bit. They include non-canonical
instruction and data pointers as saved metadata only. The separate
[restore fixture](../hex-rune/tests/x87-pointers.c) also tests edited
contexts and legacy environments. See [adaptive x87](../../docs/adaptive-x87.md) for the exact
coverage and the physical benchmark procedure. Landing pads record the
actual next RIP. The case specifies the dispatcher exit expected for each
control transfer. Only architecturally undefined RFLAGS bits are masked.
The host reports dispatcher contracts, including deliberate traps, separately
from native comparisons.

The x87 comparison tests vary TOP and the logical source independently.
They include signed zero, adjacent binary80 values, exceptional operands
and pending status. The SAHF cases check overflow and carry across
status transfers. The [threaded Win64 test](../hex-rune/tests/x87-sahf.c)
also covers unaligned indexed loads in the Wine recovery path.

The streaming store cases use all 256 byte selection masks. They check
two MASKMOVQ register combinations, 32-bit implicit addressing and two
MOVNTQ address forms against native x86. The [fault fixture](../hex-rune/tests/x87-stream.c)
compares the same operations across protected pages and with pending x87
exceptions.

The guarded FP reduction loop cases cover 96 binary64 dot-product runs
across all 16 MXCSR modes and 48 scalar+packed binary32 N-body-shaped runs
across all 4 rounding modes and both FTZ settings, exercising normal
commits alongside subnormal input (`IDC`), subnormal output (`UFC`),
quiet NaN, signaling NaN (`IOC`) and overflow rollbacks. The
[loop fault fixture](../hex-rune/tests/x87-fploop.c) verifies the same
kernels together with 20 protected-page faults across all four input
streams.

The MMX conversion cases check both register and memory operands, including
XMM1, XMM14 and XMM15. They compare the physical x87 slots, MXCSR, carry
and XMM results. Five short sequences also check that a subsequent scalar
add preserves the upper lanes written after a register was cleared. The
[Win64 fixture](../hex-rune/tests/x87-convert.c) tests fault priority and
the state visible to an exception handler separately.

The scalar multiply and sum tests cover 192 combinations of operand
triples, precision, operation and rounding per configuration. They include
NaNs that require replay after a multiply. The [memory fault fixture](../hex-rune/tests/x87-sumfault.c)
checks the interrupted XMM and x87 values at the source and destination
separately under Linux and Wine.

Each configuration also checks 1,920 pairs of dependent sums with and
without a leading square, 384 standalone squares and 15 shuffles after
an intervening scalar operation. The [chain fixture](../hex-rune/tests/x87-chains.c)
checks the full destination, MXCSR, carry, x87 status and a live stack
value on the handset and in Wine.

The two RUNE v2 runs with trace fusion disabled repeat the x87 and FXSAVE
image comparisons. One disables both dead-flag elimination and the inline
branch cache. The other enables both. This checks that single-block decoding
still accepts operations handled directly by RUNE v2.

Set `OMEN_TRACE=1` for case numbers and instruction bytes, or
`OMEN_COVERAGE=1` to list decoded mnemonics. `OMEN_DUMP_CODE` can point to a
new file for a raw little-endian stream of the worker's AArch64 words.
The random suite uses a fixed xorshift64 seed so case numbers are reproducible.

The separate ARM64 test runs four threads against the same translated
LOCK XADD block. It checks both naturally aligned and misaligned operands.
An atomic operand spanning two aligned 16-byte regions exits as
`Unimplemented` before any memory update.
