# Experimental scalar reductions

This [source patch](reduction.patch) is relative to HEX revision 84. It changes the translation cache revision to 85. The [tested DLL](host.txt) is a separate build. Apply the patch only to a disposable copy of the revision 84 source with the same toolchain.

## Proof and fallback

The translator examines at most twelve register instructions. It tracks which input lane each copy or broadcast came from. It can combine two or more products and two or more additions or subtractions. An internal entry, a speculative checkpoint or a memory access stops the group. A product cannot take an earlier arithmetic result as an input.

A single 64-bit transfer can check two binary32 values. The dispatch code takes the XOR of the pair and a one-bit left shift, then clears the bits set in a one-bit left shift of that XOR. Bit 30 of each lane is set precisely for exponent prefixes 011 and 100. The [local proof](bounds.py) checks the predicate, the number of source registers and the [magnitude bounds](bounds.csv). The test ignores the sign bit. A second path accepts signed zero as well.

Each nonzero input has magnitude at least 2⁻³¹ and below 2³³. Each nonzero rounded product therefore lies between 2⁻⁶² and 2⁶⁶ and is a multiple of 2⁻⁸⁵. The inputs also lie on that grid. Adding or subtracting two such numbers preserves the grid. If the rounded spacing is finer, the exact sum is representable. If coarser, the rounded result is still on the grid. Even twelve doublings of 2⁶⁶ cannot overflow. Thus cancellation gives either an exact zero or a normal value. The emitter retains the original precision and rounding at every step.

The code checks the inputs before any write. On a miss it uses the existing integer evaluator for each scalar arithmetic operation and restores each intermediate destination in order. A pending x87 value, MXCSR, integer carry and all 128 bits of each observed vector remain visible to the test. The scope is masked arithmetic. The proof does not model exceptions, code generation or instruction decoding.

## Observations

The [native fixture](test.c) uses all four rounding modes with both DAZ and FTZ settings. Each record contains three full vectors, MXCSR, the x87 status word, the spilled x87 value and carry. The basic test has 32,768 records. Defining `WIDE_REDUCTIONS` runs 24 sequences with 393,216 records instead.

The [Wine replay](results.csv) found 4,433 differing basic records and 39,283 differing extended records on revision 84 per trace setting. The vector and MXCSR difference counts overlap. These are scalar SSE errors. The x87 and carry fields agreed. An early guard counted lanes and rejected a fifth lane within four registers. Three extended sequences fell back to ordinary translation and 4,593 records still differed in the tested trace setting. The revised guard counts registers. Both the [Pixel](pixel.csv) and the Wine replay then matched all 425,984 native records in each trace setting.

The proof applies only to the recognised groups. For example, an isolated multiply with different source registers may still lack an exact denormal flag. Revisions 86 and 87 leave this SSE path unchanged.

## Reproduction

Run from the repository root in the disposable copy. The Wine tests require the local ARM64 sysroot and QEMU. The bounds script uses the same Z3 environment as the other arithmetic proofs. The native output supplies the reference for each comparison.

```bash
set -eo pipefail
source scripts/env.sh
d=docs/adaptive-x87/reductions
# Return the disposable revision 87 source to the revision 84 emitter.
git apply --reverse --check docs/adaptive-x87/rev87/stream.patch
git apply --reverse docs/adaptive-x87/rev87/stream.patch
git apply --reverse --check docs/adaptive-x87/rev86/direct.patch
git apply --reverse docs/adaptive-x87/rev86/direct.patch
git apply --check "$d/reduction.patch"
git apply "$d/reduction.patch"
cargo test --locked -p hex-charm register_reduction_inputs
scripts/build-dll.sh
out=$(mktemp -d "$HEX_ROOT/target/reduction.XXXXXX")
export HEX_WINEPREFIX=$out/prefix
for size in basic wide; do
    flags=()
    if [[ $size == wide ]]; then flags+=(-DWIDE_REDUCTIONS); fi
    gcc -O2 "${flags[@]}" "$d/test.c" -o "$out/native"
    "$out/native" >"$out/$size.native"
    x86_64-w64-mingw32-clang -O2 -D__USE_MINGW_ANSI_STDIO=0 "${flags[@]}" "$d/test.c" -o "$out/$size.exe"
    for trace in 0 1; do
        HEX_V2_TRACE=$trace WINEDEBUG=+loaddll scripts/run-hex-wine.sh "$out/$size.exe" \
            >"$out/$size-$trace.raw" 2>"$out/$size-$trace.log"
        grep -q "engine=2 .* trace=$trace " "$out/$size-$trace.log"
        tr -d '\r' <"$out/$size-$trace.raw" | cmp - "$out/$size.native"
    done
done
python3 "$d/bounds.py" | cmp - "$d/bounds.csv"
```

## Pinned N-body comparison

Against reduced HEX on the same Pixel, this build lost all four launch pairs on CPU 0 and won all four on CPUs 4 and 6. The [paired changes](pinned/workloads.csv) in elapsed time were +9.14%, −5.16% and −8.03%, respectively. Each [launch](pinned/workloads.txt) used the same Win64 workload, CRT setting and CPU for the pair, with alternating engine order, [loader checks](pinned/loaders.txt) and [binary hashes](pinned/hashes.txt). All checksums agreed. This series used only N-body. The broader revision 83 run interleaved other workloads, so subtracting the two sets of percentages would give an unreliable estimate of the effect of this change.
