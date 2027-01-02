# ASLR-Relocatable Grimoire v2 & Path B Android `nativeLibraryDir` PSS Blueprint

**Status:** Forensic PSS model + host-verified `HEXGRIM3` relocatable shared-bundle prototype (`crates/hex-rune/src/grimoire_v2.rs::reloc`)
**Ground Truth Archive:** Pixel 7 Pro `smaps` + PE-section forensics (`pixel7pro-smaps-v030.jsonl`, Wine 12.0-rc3 Hangover, OpenTTD 16.0 100k-tick 9-PID snapshot)
**North Star Target:** `≤ 50%` of Native ARM64 PSS (`≤ 78.8 MiB` vs `v0.4.0` Native `157.5 MiB`, or `≤ 79.9 MiB` vs `smaps` archive Native `159.84 MiB`)

---

## 1. Exact Pixel 7 Pro 9-PID `smaps` Baseline Accounting

Every number in this blueprint is computed directly from the 100k-tick 9-PID `/proc/<pid>/smaps` + PE-section dump in `pixel7pro-smaps-v030.jsonl` (`openttd.exe`, `explorer.exe`, `winedevice.exe`, `services.exe`, `svchost.exe`, `rpcss.exe`, `plugplay.exe`, `wineserver`, `start.exe`).

### 1.1 Total 9-PID Memory Breakdown (100k Ticks)

| Memory Bucket (`bucket:perms`) | Native ARM64 PSS | `HEX v0.3/v0.4` PSS | `HEX` Private_Dirty | `HEX` Shared_Clean | Root Cause |
|---|---:|---:|---:|---:|---|
| `pe_anon_twpe:r-xp` (Wine DLL `.text` `memcpy`) | 73.75 MiB | 73.75 MiB | 73.75 MiB | 0.00 MiB | Android `noexec` fallback copies PE `.text` into private anon RAM per PID (up to 8× duplicated!) |
| `pe_file:r--p` (PE `.rdata` / headers) | 24.97 MiB | 23.67 MiB | 9.31 MiB | 29.89 MiB | File-backed `.rdata`, plus `9.31 MiB` COW-dirtied by Wine relocations/IAT fixups |
| `pe_file:rw-p` (PE `.data` / `.bss`) | 3.33 MiB | 2.81 MiB | 1.16 MiB | 3.87 MiB | Per-process writable DLL globals |
| `anon_rw_private:rw-p` (Heaps + HEX metadata) | 23.50 MiB | 31.83 MiB | 31.83 MiB | 0.00 MiB | `openttd.exe`: `14.54 MiB` Native vs `22.87 MiB` HEX (**+8.33 MiB** HEX WARD/CURSE/IBC/allocator overhead); 7 Wine services: `8.96 MiB` |
| `other:r-xp` (**Unnamed `openttd.exe` + `hex.dll` `.text`**) | 14.91 MiB | 15.03 MiB | 15.01 MiB | 0.09 MiB | **`13.71 MiB` (`14,036 KiB`) `openttd.exe` `.text`** + **`1.30 MiB` (`1,336 KiB`) `hex.dll` `.text`** eagerly copied into private anon `r-xp`! |
| `other:r--p` (**Unnamed `openttd.exe` + `hex.dll` `.rdata`** + NLS/themes) | 5.87 MiB | 5.41 MiB | 3.22 MiB | 7.40 MiB | **`2.70 MiB` `openttd.exe` `.rdata`** + **`0.27 MiB` `hex.dll` `.rdata`** + `2.44 MiB` Wine NLS/themes/shm |
| `wineserver` (all mappings) | 8.07 MiB | 8.07 MiB | 7.35 MiB | 1.38 MiB | `7.29 MiB` private heap + `0.78 MiB` binary/shm |
| `rwx_jit_slabs:rwxp` (`hex-ward` JIT code) | 0.00 MiB | 6.96 MiB | 6.96 MiB | 0.00 MiB | `openttd.exe` translated ARM64 code slabs (`7,128 KiB`) |
| `wine_unix_libs` (`.so` host libs) | 5.13 MiB | 5.13 MiB | 0.97 MiB | 20.32 MiB | Already clean file-backed `MAP_PRIVATE` RO+X (`0.00 MiB` `.text` Private_Dirty across all 8 PIDs!) |
| `thread_stacks` + misc `other:rw` + `hex.dll` | 0.32 MiB | 0.36 MiB | 0.36 MiB | 0.00 MiB | Stack frames & small metadata |
| **TOTAL 9-PID PSS** | **159.84 MiB** | **173.01 MiB** | **149.92 MiB** | **62.95 MiB** | *(v0.4.0 live telemetry: `175.2 MiB` HEX vs `157.5 MiB` Native)* |

### 1.2 Exact Multi-PID PE Duplication Forensics (`pe_images`)

Out of `73.75 MiB` of `pe_anon_twpe:r-xp`:
- **Multi-PID Wine DLLs (`>1` process, up to 8 processes):** `63.38 MiB` total `Private_Dirty` `.text`.
  - Top offenders: `ucrtbase.dll` (`10.50 MiB` across 8 PIDs), `kernelbase.dll` (`8.50 MiB` × 8), `ntdll.dll` (`8.50 MiB` × 8), `msvcrt.dll` (`7.00 MiB` × 7), `rpcrt4.dll` (`4.81 MiB` × 7), `kernel32.dll` (`4.00 MiB` × 8), `advapi32.dll` (`2.62 MiB` × 7), `user32.dll` (`2.50 MiB` × 2), `shell32.dll` (`2.25 MiB` × 2).
  - Deduplicating multi-PID `r-xp` to 1 physical copy saves **`49.44 MiB`** (leaving **`13.94 MiB`** unique multi-PID `.text`).
- **Single-PID Wine DLLs (`1` process, e.g., `wined3d.dll` `4.31 MiB`, `opengl32.dll` `1.38 MiB`, `bcrypt.dll` `0.56 MiB`, `d3d11.dll` `0.50 MiB`, `ntoskrnl.exe` `0.50 MiB`):** **`10.38 MiB`** `Private_Dirty` `.text`.
- **Multi-PID COW-dirtied `.rdata` (`r--p`):** `7.55 MiB` across >1 PID (deduplicating saves **`5.62 MiB`**, leaving `1.93 MiB`).

### 1.3 Key New Forensic Discovery: Eager Anonymous Copy of `openttd.exe` (`16.41 MiB`)

Inspection of the `other:r-xp` (`15.03 MiB`) and `other:r--p` (`5.41 MiB`) buckets uncovered a major hidden cost that affects BOTH Native and HEX:
- `0x00011000..0x00dc6000` (`r-xp`, unnamed): **`14,036 KiB` (`13.71 MiB`)** — the **entire** `.text` of `openttd.exe`, eagerly `memcpy`'d into non-evictable `Private_Dirty` anonymous RAM!
- `0x00dc6000..0x01079000` (`r--p`, unnamed): **`2,764 KiB` (`2.70 MiB`)** — `openttd.exe` `.rdata`, also eagerly copied into `Private_Dirty`!
- `0x711b61000..0x711cf4000` (`r-xp` + `r--p`, unnamed): **`1,612 KiB` (`1.57 MiB`)** — `hex.dll` `.text` + `.rdata`, copied into anonymous `Private_Dirty`!

**Critical HEX Architectural Advantage over Native ARM64:**
- Under **Native ARM64 Wine**, `openttd.exe`'s `13.71 MiB` `.text` MUST be `PROT_EXEC` to execute on the CPU, so under Android `noexec` storage Wine is forced to `memcpy` all `13.71 MiB` into anonymous `Private_Dirty` RAM.
- Under **HEX**, `openttd.exe` is **x86-64 machine code — it NEVER executes natively on the ARM64 CPU!** HEX only reads guest code bytes during translation. Therefore:
  1. Wine/HEX can map x86-64 `openttd.exe` `.text` directly from disk with **`mmap(..., PROT_READ, MAP_PRIVATE, fd, ...)`** (zero `PROT_EXEC`, zero SELinux `execmod`/`noexec` violation, zero `memcpy`!).
  2. Linux demand-pages **only the touched x86-64 code pages** (`~2.0–3.0 MiB` during a 100k-tick run, vs `13.71 MiB` eagerly copied!) as clean, kernel-evictable `Private_Clean` page cache — and on a **warm Grimoire v2 hit**, HEX does **not even touch the x86-64 `.text` page at all** (`~0.5–1.0 MiB` touched for `.rdata`/imports only)!
  3. Savings from demand-paged RO `openttd.exe` alone: **`−10.5 to −12.7 MiB` PSS** on warm runs!

---

## 2. ASLR-Relocatable Grimoire v2 (`HEXGRIM3` Shared RO+X Code Cache)

### 2.1 Why Current Grimoire v2 (`HEXGRIM2`, `FORMAT_VERSION = 1`) Fails Multi-Process Sharing & ASLR

In `crates/hex-rune/src/grimoire_v2.rs` today:
1. **ASLR fragility:** `Header` and `LoadedGrimoire::parse_and_validate` require exact equality on both `image_base` and `img_anchor`. Any ASLR rebase across boots or processes invalidates the entire cache.
2. **Per-process `Private_Dirty` duplication:** Even on a cache hit, `lookup_into` deserializes trace words into `V2Scratch` and copies them via `hex_ward::try_emit_split_unflushed` into each process's private `rwxp` heap slab (`6.96 MiB` `Private_Dirty` in `openttd.exe`). If multiple Wine processes execute shared x86-64 DLLs (e.g., game launchers, CEF helpers, shared plugins), every process duplicates both the `Private_Dirty` JIT slabs and `hex-curse` metadata.
3. **In-place direct-chain patching causes COW faults:** `hex-ward` overwrites `MOVZ x6, #target` with `B host_target` inside live code pages, which would trigger copy-on-write on any file-backed mapping.

### 2.2 `HEXGRIM3` Design (Prototyped in `crates/hex-rune/src/grimoire_v2.rs::reloc`)

HEX's RUNE v2 code generator is already **99%+ ASLR-relocatable** because `emit_const_anchor` materialises every guest address within `±16 MiB` of `x11` (`img_anchor = image_base + anchor_rva`) as pure register-relative `add/sub xD, x11, #hi, lsl #12; add/sub xD, xD, #lo`! That window (`32 MiB`) covers 100% of OpenTTD (`16.8 MiB`) and 100% of Wine system DLLs with **zero guest-base relocations in the instruction stream**.

`HEXGRIM3` turns that property into a **zero-`Private_Dirty`, `MAP_SHARED` RO+X** persistent code cache:

```
┌────────────────────────────────────────────────────────────────────┐
│ Offset 0x0000: Header (80 B)                                       │
│   magic="HEXGRIM3", version=2, codegen_rev=CODEGEN_REV             │
│   file_checksum (64-bit over [24..EOF])                            │
│   RelocImageIdentity: { timestamp, size_of_image, entry_rva,       │
│                         anchor_rva, text_hash, abi_flags }         │
│   (NO image_base! Valid under ANY ASLR load address!)              │
├────────────────────────────────────────────────────────────────────┤
│ Offset 0x0050: Sorted RVA Directory (20 B / entry)                 │
│   { guest_rva, code_off, code_len, guest_len, ext_links }          │
│   Binary-searchable directly on the MAP_SHARED RO mapping          │
├────────────────────────────────────────────────────────────────────┤
│ Offset align_4k(dir_end): Immutable RO+X Code Section              │
│   Mapped `PROT_READ | PROT_EXEC, MAP_SHARED` across N processes!   │
│   • All in-image VAs use `x11` (`runtime_anchor(image_base)`)      │
│   • All intra-bundle direct chains pre-linked ONCE at pack time    │
│     as PC-relative ARM64 `B #imm26` (works at ANY host mmap addr!) │
│   • External / uncached edges exit cleanly via per-thread IBC      │
│     (`x16`) or a tiny per-process RW GOT table (0 COW on .text!)   │
├────────────────────────────────────────────────────────────────────┤
│ Unwind / Flag-Recipe / Out-of-Window Reloc Section (MAP_SHARED RO) │
│   Keyed strictly by `guest_rva` + `code_off` (no private copy!)    │
└────────────────────────────────────────────────────────────────────┘
```

### 2.3 Strict SMC, Version, and Security Invalidation Contract

1. **Identity gate:** Rejects bundle immediately on any mismatch in `timestamp`, `size_of_image`, `entry_rva`, `anchor_rva`, `text_hash` (full 64-bit hash over committed RX PE sections), `abi_flags` (exact host ISA feature bits + compiler flags), `CODEGEN_REV`, or full-file `file_checksum`.
2. **Self-Modifying Code (SMC) / `VirtualProtect` / `UnmapViewOfSection`:** Any write-protect or unmap touching `[image_base, image_base + size_of_image)` immediately flips `GRIMOIRE_DIRTY` (existing lock-free atomic in `grimoire_v2.rs`), flushes IBC entries pointing into the shared RO+X mapping (`epoch += 1`), and falls back to private `hex-ward` compilation.
3. **Images > 32 MiB (`SizeOfImage > 32 MiB`):** Any in-image guest constant outside `x11 ± 16 MiB` is emitted as a 3-instruction base-relative sequence (`movz/movk x12, #delta_rva; add xD, x11, x12`) rather than an absolute `movz/movk` VA, keeping the RO+X code section **100% pure-PIC with zero runtime relocations** even for 100+ MiB AAA game binaries.
4. **Android SELinux `execmod` / `noexec` compliance:** On Android, persistent Grimoire caches stored in app data cannot be `mmap(PROT_EXEC)` directly if the partition is `noexec` or blocked by `app_data_file:execute`. Two Android-sanctioned execution paths exist:
   - **Shared sealed `memfd` (`MFD_CLOEXEC | MFD_ALLOW_SEALING` + `F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW`)** owned by a broker/wineserver and passed via SCM_RIGHTS to all Wine processes (`MAP_SHARED | PROT_READ | PROT_EXEC`, zero `Private_Dirty` duplication across processes, clean `Shared_Clean` accounting).
   - **AOT pre-compiled `.so` / ELF container inside APK `nativeLibraryDir`** (for Wine ARM64EC/x86-64 system DLLs and pre-baked packs), which Android's SELinux policy (`apk_data_file` / `system_lib_file`) natively permits as clean file-backed `PROT_READ | PROT_EXEC` with kernel demand paging and eviction!

### 2.4 Prototype Verification

`crates/hex-rune/src/grimoire_v2.rs::reloc` and its unit test `reloc_grimoire_v2_serves_multiple_aslr_bases_with_zero_code_mutation` verify:
- A single 4 KiB-aligned `HEXGRIM3` bundle validates identically under two completely distinct ASLR bases (`0x1_4000_0000` and `0x7ff6_2100_0000`) with `runtime_anchor` computing `0x1_40a0_0000` and `0x7ff6_21a0_0000`.
- Intra-bundle `LinkSite`s are pre-patched once into exact PC-relative `B #imm26` (`0x1400_0002`), while external links remain untouched.
- Zero bytes in the RO+X code section are mutated (`code_section_hash` identical across views).
- Any `text_hash`, `anchor_rva`, or byte-flip tampering rejects the bundle cleanly.

---

## 3. Path A vs Path B PSS Waterfall & Honest North Star Floor Analysis

Using the exact 100k-tick Pixel 7 Pro `smaps` archive (`HEX = 173.01 MiB`, `Native = 159.84 MiB`, **50% Native North Star = `79.92 MiB`**; scaled to `v0.4.0` `175.2 / 157.5 MiB` → **`78.8 MiB`**):

### 3.1 Step-by-Step PSS Reduction Waterfall (Grounded in Exact `smaps` KiB)

| Stage / Mechanism | Exact Delta (MiB) | Projected 9-PID PSS | % of Native (`159.84 MiB`) | Accounting Basis |
|---|---:|---:|---:|---|
| **Baseline (`HEX v0.3/v0.4` `smaps` 100k)** | — | **173.01 MiB** | **108.2%** | Measured Pixel 7 Pro `pixel7pro-smaps-v030.jsonl` |
| **1. Path A: Shared `memfd` for multi-PID PE `.text`** (in validation by P1) | **−49.44 MiB** *(practical −42 to −49)* | **123.57 MiB** | **77.3%** | Exact 8-way dedup of `63.38 MiB` multi-PID `pe_anon_twpe:r-xp` → `13.94 MiB` (1 copy) |
| **2. Path B: Package Wine ARM64EC DLLs + `hex.dll` in Android `nativeLibraryDir`** (file-backed RO+X clean `mmap`, zero `noexec` `memcpy`, demand-paged & evictable) | **−14.0 to −18.5 MiB** | **105.1–109.6 MiB** | **65.7–68.6%** | Converts remaining `13.94 MiB` multi-PID + `10.38 MiB` single-PID + `1.57 MiB` `hex.dll` + `5.62 MiB` multi-PID `.rdata` COW from eager `Private_Dirty` to demand-paged RO clean mappings (cold Wine DLL pages never fault in: ~50–60% of `25.9 MiB` `.text` is untouched during headless/game runs, plus eliminates `5.62 MiB` multi-PID `.rdata` COW via pre-rebased preferred addresses) |
| **3. Demand-paged RO (`PROT_READ`) x86-64 `openttd.exe` `.text`/`.rdata`** (HEX-unique win!) | **−10.5 to −12.7 MiB** | **92.4–99.1 MiB** | **57.8–62.0%** | Eliminates eager `memcpy` of `13.71 MiB` `.text` + `2.70 MiB` `.rdata`; under warm Grimoire v2, x86-64 `.text` pages are never executed and barely touched (`~1.0–3.2 MiB` active) |
| **4. ASLR-Relocatable Grimoire v2 (`HEXGRIM3` RO+X) + WARD/CURSE Slab Compaction** | **−8.0 to −11.5 MiB** | **80.9–91.1 MiB** | **50.6–57.0%** | Compacts `6.96 MiB` `rwx_jit_slabs` (Tier-1 cold + Tier-2 hot ~4–5 MiB file-backed/evictable RO+X instead of non-evictable `Private_Dirty`) + trims HEX's `+8.33 MiB` `anon_rw_private` delta in `openttd.exe` (`22.87` vs Native `14.54 MiB`) by shrinking CURSE/WARD metadata & lazy-allocating IBC/tables (`−4.5 to −6.5 MiB`) |
| **5. Wine Prefix Daemon Pruning (DroidDeck-HEX headless/game profile)** | **−12.0 to −18.0 MiB** | **63.0–79.1 MiB** | **39.4–49.5%** | Look at the 7 background Wine daemons (`explorer.exe` `24.49 MiB`, `winedevice.exe` `14.48 MiB`, `services.exe` `11.01 MiB`, `svchost.exe` `8.77 MiB`, `rpcss.exe` `8.71 MiB`, `plugplay.exe` `8.61 MiB`, `start.exe` `5.58 MiB`)! Even AFTER Path B deduplicates their shared PE `.text`, those 7 processes still hold **`8.96 MiB` of private `anon_rw_private` heaps** + **`~6–9 MiB` of per-process `.data`/`.rdata` COW + `wined3d`/`opengl32`/`aero.msstyles` (`8.44 MiB`)** loaded solely by `explorer.exe`/`winedevice.exe`! |

### 3.2 Honest Irreducible Floor Quantification

Can HEX reach **`≤ 50%` of Native PSS (`≤ 78.8–79.9 MiB`)** honestly without cheating?

**YES — but ONLY by combining ALL FOUR layers above, and NOT from Path A + Grimoire alone!** Here is the exact, honest irreducible floor math:

1. **Irreducible `openttd.exe` game data + Wine/Linux runtime floor (`~42–48 MiB`):**
   - `openttd.exe` game heap (`anon_rw_private` in Native): **`14.54 MiB`** (world map, vehicles, pathfinder, sprites — genuinely irreducible!).
   - `wineserver` (`7.29 MiB` heap + `0.78 MiB` code): **`8.07 MiB`** (can shrink ~2–3 MiB if unused services don't register handles, irreducible floor `~5.5 MiB`).
   - `wine_unix_libs` (clean shared `.so` host libs): **`5.13 MiB`** (already optimal `Shared_Clean`).
   - Active hot Wine DLL `.text` + `.rdata` + `.data` (1 demand-paged copy of `ntdll`, `kernelbase`, `ucrtbase`, `user32`, `gdi32`, etc.): **`~10–14 MiB`**.
   - Active HEX translated ARM64 code + minimal WARD/CURSE/IBC state: **`~5–7 MiB`** (and clean file-backed `HEXGRIM3` pages are kernel-reclaimable under memory pressure!).
   - Active x86-64 `openttd.exe` `.rdata`/touched `.text` (demand-paged RO): **`~1.5–3.0 MiB`**.
   - **Sum of irreducible single-game + Wine + HEX core floor: `~44–52 MiB` (`28%–33%` of Native PSS)!**

2. **What stops Path A + Path B + Grimoire alone at `~81–91 MiB` (`51%–57%` Native) unless daemon pruning is also done:**
   - The 7 idle Wine background processes (`explorer.exe`, `winedevice.exe`, `services.exe`, `svchost.exe`, `rpcss.exe`, `plugplay.exe`, `start.exe`) retain **`8.96 MiB`** of private anonymous heaps (`explorer.exe` alone holds `3.89 MiB` heap + `wined3d.dll`/`opengl32.dll` `8.14 MiB`!) + **`~4–6 MiB`** of per-process writable `.data`/IAT COW + **`~2.5 MiB`** of Wine NLS/theme mappings (`~20–24 MiB` total even after Path B!).
   - **Therefore:**
     - **Path A alone:** `~124–131 MiB` (`~78%–82%` Native)
     - **Path A + Path B (`nativeLibraryDir`) + RO demand-paged guest `.exe` + `HEXGRIM3` + WARD/CURSE compaction:** **`~81–91 MiB` (`~51%–57%` Native)** — right at the doorstep of `50%`, with **zero** Wine daemon changes!
     - **Adding lazy/on-demand Wine daemon & graphics-DLL loading in DroidDeck-HEX** (skipping `winedevice`/`plugplay`/`svchost`/`rpcss` and `wined3d`/`aero.msstyles` when unused by the app): **`~63–75 MiB` (`~40%–47%` Native)** — cleanly clearing the **`≤ 50%` Native PSS** North Star!

---

## 4. Concrete Android Packaging Blueprint for Path B (`nativeLibraryDir`)

Android's linker and SELinux (`apk_data_file` / `system_lib_file`) allow clean `mmap(PROT_READ | PROT_EXEC, MAP_PRIVATE, fd)` **only** for files residing under the app's extracted `nativeLibraryDir` (`/data/app/.../lib/arm64/`) with `lib*.so` naming (installed by Android PackageManager with `android:extractNativeLibs="true"`):

1. **Deterministic Packaging Convention:**
   - Package every Wine ARM64EC system PE DLL (`ntdll.dll`, `kernelbase.dll`, `ucrtbase.dll`, `msvcrt.dll`, `kernel32.dll`, `rpcrt4.dll`, `advapi32.dll`, `user32.dll`, `gdi32.dll`, `shell32.dll`, `wined3d.dll`, etc.) plus `hex.dll` in `lib/arm64/` as `libwinepe_<name>.so` (raw PE bytes unchanged, or 4 KiB-section-aligned PE so `FileAlignment == SectionAlignment == 4096`!).
   - **Critical Alignment Detail:** Standard PE files often have `FileAlignment = 512` while `SectionAlignment = 4096`, which prevents direct zero-copy `mmap` of PE sections from the file! Running a 20-line build-time PE-realigner (`FileAlignment = 4096`, re-fixing section `PointerToRawData` and preferred `ImageBase` to non-overlapping slots in `[0x6a00_0000_0000, 0x6bff_ffff_ffff)`) enables:
     - **Zero-copy `mmap(PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, sec.PointerToRawData)`** directly from `nativeLibraryDir`!
     - **Zero base-relocation COW faults** (`−5.62 MiB` multi-PID `.rdata` `Private_Dirty` eliminated!) because preferred `ImageBase` slots never collide across Wine DLLs!
2. **Wine Loader Integration (`dlls/ntdll/unix/virtual.c`):**
   - When `map_image_into_view` maps a system DLL on Android, check `$HEX_NATIVE_PE_DIR/libwinepe_<lower_name>.so` (inside `nativeLibraryDir`).
   - If present and `FileAlignment == 4096`, `mmap` `.text` directly with `PROT_READ | PROT_EXEC, MAP_PRIVATE` and `.rdata` with `PROT_READ, MAP_PRIVATE` — completely bypassing Android's `noexec` anonymous `memcpy` fallback!
   - For guest x86-64 `.exe`/`.dll` images under HEX (`IMAGE_FILE_MACHINE_AMD64`), map `.text` with **`PROT_READ` only (`MAP_PRIVATE`)** so Linux demand-pages x86-64 code on translation miss instead of eagerly `memcpy`-ing the entire binary!
3. **HEX Allocator / Metadata Compaction (closing the `+8.33 MiB` `anon_rw_private` gap in `openttd.exe`):**
   - Audit `openttd.exe`'s `+8.33 MiB` `anon_rw_private` excess (`22.87` vs `14.54 MiB` Native): caused by `hex-ward` range/edge arenas, `hex-curse` per-instruction unwind tables (`insn_map` + `flag_recipes`), and eager 64 KiB `Ibc` tables.
   - Moving immutable `HEXGRIM3` unwind metadata into the `MAP_SHARED` read-only file mapping and compacting `hex-curse` delta-encoded unwind maps recovers `~4.5–6.5 MiB` of `Private_Dirty` RAM directly inside `openttd.exe`.
