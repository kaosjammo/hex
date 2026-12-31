#!/usr/bin/env python3
"""Compare scalar guard and exact square observations against native hardware."""
import argparse
import csv
import re
import sys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native")
    parser.add_argument("translated")
    parser.add_argument("--legacy", action="store_true", help="check the revision 62/63 stream")
    args = parser.parse_args()
    out = csv.writer(sys.stdout, lineterminator="\n")
    out.writerow(("form", "instruction", "records", "differences"))
    scalar = re.compile(r"GUARDS (\d+) ([0-9a-f]{32}) ([0-9a-f]{4}) ([01])")
    square = re.compile(r"GUARDS (\d+) ([0-9a-f]{66})")
    mixed = re.compile(r"GUARDS (\d+) ([0-9a-f]{214})")
    forms = ("register", "memory", "self", "copy")
    groups = [(form, op, 16384) for form in forms for op in ("ADDSS", "SUBSS", "ADDSD", "SUBSD")]
    groups += [("square", op, 3072) for op in ("FADDP", "FMULP")]
    groups.append(("mixed", "FLDCW/ADDSD/SUBSD", 49152))
    if not args.legacy:
        groups.append(("transitions", "FLDCW/ADDSD/SUBSD", 262144))
    profiles = {}
    errors = n = 0
    with open(args.native) as native, open(args.translated) as translated:
        for form, op, count in groups:
            pattern = {"square": square, "mixed": mixed, "transitions": mixed}.get(form, scalar)
            diff = 0
            for _ in range(count):
                expected = native.readline().rstrip()
                observed = translated.readline().rstrip()
                for row in (expected, observed):
                    match = pattern.fullmatch(row)
                    if not match or match[1] != str(n):
                        raise SystemExit(f"Missing or malformed guard record {n}")
                if form == "square":
                    image = bytes.fromhex(expected.split()[2])
                    cw = 0x7f | ((0, 2, 3)[(n-262144)//256 % 3] << 8) | ((n-262144)//768 % 4 << 10)
                    if int.from_bytes(image[:2], "little") != cw or image[4] or image[3] & 0x38:
                        raise SystemExit(f"Unexpected native x87 environment at {n}")
                elif form in ("mixed", "transitions"):
                    data = bytes.fromhex(expected.split()[2])
                    index = n - 268288
                    mode, mxmode = (index >> 8) % 12, index // 3072
                    rounding = mode // 3
                    controls = [(0, 2, 3)[(mode + stage) % 3] for stage in range(2)]
                    if form == "transitions":
                        k = index - 49152
                        mxmode, rounding = k >> 14, (k >> 12) & 3
                        controls = [(k >> 8) & 3, (k >> 10) & 3]
                        # The sampled Ryzen treats PC=01 as PC=11. Check
                        # every byte except the two stored control words.
                        if not k % 4096:
                            profiles.clear()
                        key = (k % 256, *(3 if pc == 1 else pc for pc in controls))
                        payload = data[2:53] + data[55:]
                        if profiles.setdefault(key, payload) != payload:
                            sys.exit(f"Native PC=01 differs from PC=11 at {k}")
                    mx = 0x1f84 | ((mxmode & 3) << 13) | ((mxmode & 4) << 4) | ((mxmode & 8) << 12)
                    for stage, rc in enumerate((rounding, 3 - rounding)):
                        state = data[53*stage:53*(stage+1)]
                        cw = 0x7f | (controls[stage] << 8) | (rc << 10)
                        csr = int.from_bytes(state[33:37], "little")
                        if (int.from_bytes(state[:2], "little") != cw or state[4] or state[3] & 0x38
                                or csr & ~0x3f != mx & ~0x3f or csr & mx != mx or any(state[45:])):
                            raise SystemExit(f"Invalid native mixed state at {n}, stage {stage}")
                        mx = csr
                    if data[-1] != 1:
                        raise SystemExit(f"Native mixed carry lost at {n}")
                elif not expected.endswith(" 1"):
                    raise SystemExit(f"Native carry lost at {n}")
                diff += expected != observed
                n += 1
            out.writerow((form, op, count, diff))
            errors += diff
        if native.read(1) or translated.read(1):
            raise SystemExit("Trailing guard records")
    if errors:
        raise SystemExit(f"{errors} differing guard records")


if __name__ == "__main__":
    main()
