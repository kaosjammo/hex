# Running OpenTTD 16.0 Win64 on HEX

These checks run the stock Win64 executable through the ARM64 Hangover Wine loader under QEMU user mode on Linux x86-64. The emulator selected with `HODLL64` is `hex.dll`. They use the existing HEX toolchain and a private Wine prefix. No game executable or game data file needs patching.

## Reproduce

Run the initial toolchain setup once as described in `scripts/env.sh`. The DLL build also needs Rust nightly with rust-src. The extra setup downloads [OpenGFX 8.0](https://cdn.openttd.org/opengfx-releases/8.0/manifest.yaml) and the pinned Debian packages for ARM64 X11 and FreeType plus host Xvfb. It verifies SHA-256 digests and extracts files locally. The host also needs ImageMagick 7, xkbcomp, standard X libraries and Python 3.

```bash
cd /home/mike/projects/hex && source scripts/env.sh
./scripts/setup-openttd.sh
./scripts/openttd-xvfb.sh all
```

Use `help`, `world` or `frame` in place of `all` to run one check. With a private X server already running, use `./scripts/openttd-hex.sh` with the same arguments. Keep other OpenTTD instances out of the test prefix. The native ARM64 window helper targets OpenTTD windows in that prefix.

Each invocation prints a fresh directory under `.cache/stage2`. It contains stdout, Wine loader logs, exit codes and any game files. The checks run these guest commands with `WINEDEBUG=+loaddll`. Here `config` is the absolute Windows path to the generated world.cfg, and `runner` is the absolute path to scripts/run-hex-wine.sh.

```bash
"$runner" "$OPENTTD_EXE" -h
"$runner" "$OPENTTD_EXE" -v null:ticks=100 -r 640x480 -s null -m null -b 32bpp-simple -I OpenGFX -c "$config" -x -Q -G 12345 -g
"$runner" "$OPENTTD_EXE" -v win32:no_threads -r 800x600 -s null -m null -b 32bpp-simple -I OpenGFX -c "$config" -x -Q -G 12345 -g
```

- **Help** writes to a Windows dialogue. The helper reads its edit control with WM_GETTEXT and presses OK. The captured UTF-8 text is in `help.txt`. Empty game stdout is expected for all three runs.
- **World** uses a 64×64 temperate map, sprite fonts and autosave on exit. The game-start script logs the initial date and generation seed. The independent save check decompresses the exit save and checks map dimensions, calendar and economy time, towns and industries. The tick counter includes world preparation. For a 1950 start, 2 January plus 26/74 of a day establishes 100 elapsed simulation ticks. This check does not measure the route taken by any vehicle.
- **Frame** uses the Win32 GDI driver. OpenTTD's null driver forces a null blitter, so it is unsuitable for a full graphical frame. The game-start script requests a scroll to a town in the seeded map and asks OpenTTD to run `screenshot normal size 800 600 hex-world`. The queued capture can still show the starting coastline before the scroll takes effect. Once the PNG decodes, the helper sends WM_CLOSE. The test checks exit status, dimensions and colour count, then copies the original PNG to `.cache/openttd-hex-screenshot.png`.

Both game tests use null sound and music. The X11 libraries and sprite fonts avoid a Wine font lookup failure observed on the minimal sysroot. These checks cover the tested callbacks and generated world. They do not qualify all Wine APIs, all SEH or C++ exception paths, 3D drivers or native ARM64 hardware performance.

## Emulator verification

```bash
cd /home/mike/projects/hex && source scripts/env.sh
cargo test --workspace
crates/hex-rune/tests/bridge.sh
./scripts/build-dll.sh
./scripts/verify-omen.sh
```

The bridge test opts into per-call traces. Rebuild with the default options afterwards for quiet runs. The default retains fault diagnostics and one process summary. Use `--features progress` for periodic counts or `--features trace` for individual calls. The summary counts completed block dispatches, guest instructions, EC entry calls, generated blocks including recompiles, emitted code bytes excluding alignment, and thread initialisations. It excludes EC continuations from the call count.

The OMEN script rebuilds the AArch64 worker before running `cargo run -p hex-omen -- --verify-all`. It separately disassembles the generated instructions, since the DLL verifier can only inspect static code. Native comparisons use the host x86-64 CPU.

## Implementation and coverage

SPELL now translates these 45 additional mnemonics. OMEN checks each family against the native host.

| Family | Mnemonics |
| --- | --- |
| Packed conversions | CVTDQ2PD, CVTDQ2PS, CVTPD2PS, CVTPS2PD, CVTPD2DQ, CVTTPD2DQ, CVTPS2DQ, CVTTPS2DQ |
| Floating-point predicates | CMPSS, CMPSD, CMPPS, CMPPD |
| Permutations | PSHUFLW, PSHUFHW, PSHUFB, SHUFPD, PUNPCKHBW, PUNPCKHWD, PUNPCKHDQ, PUNPCKHQDQ |
| Packing and integer arithmetic | PACKUSWB, PACKSSWB, PACKSSDW, PMULLW, PMAXSW, PMINSW, PMAXUB, PMINUB |
| Lane access | PEXTRB, PEXTRW, PEXTRD, PEXTRQ, PINSRB, PINSRW, PINSRD, PINSRQ |
| Cache hints | PREFETCHW, PREFETCHNTA, PREFETCHT0, PREFETCHT1, PREFETCHT2 |
| Control registers | STMXCSR, LDMXCSR, FNSTCW, FLDCW |

Packed conversion checks include multiple rounding modes, denormal inputs, DAZ, invalid results, memory operands and overlapping registers. The native trampoline now saves and restores the host x87 control word. Cache hints are non-faulting no-ops. CPUID and the Windows feature probes retain the existing conservative feature mask. Tests explicitly check FMA, XSAVE, OSXSAVE, AVX and AVX2 remain unavailable.

WARD grows hash chains as translations arrive and reuses invalidated entries. It rejects stale publications even on a range miss. An epoch change invalidates the entire table in constant time. The arena already grew in slabs, and CURSE already retained the associated maps for the process lifetime. The lookup test inserts 70,000 blocks, checks range overlap and clears the table. JIT code and unwind maps remain allocated until exit, so long sessions with frequent invalidations can still grow in memory.

RUNE now recovers emulator frames abandoned when RtlUnwindEx resumes through NtContinue. The guard is the restored guest stack pointer on the same downward-growing stack. The bridge tests exercise 12 translated access violations, 16 C++ throws with destructor clean-up and catches, and four concurrent guest workers with independent stack probes and a shared atomic counter. These cases cover standard Windows stacks. Explicit fibre switches across different stacks remain untested.
