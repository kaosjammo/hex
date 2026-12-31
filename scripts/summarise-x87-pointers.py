#!/usr/bin/env python3
"""Validate each native FX and legacy header before comparing the guest."""
import argparse
import csv
from struct import pack
import sys


def expected(kind, n):
    sweep = n >= 256
    i = n - 256 if sweep else n
    pending = sweep or bool(n & 4)
    signs = (i >> 16) if sweep else n & 3
    cw = ((i & 15) << 8) | (0x7e if pending else 0x7f)
    sw = (i % 8) << 11 | 1 | (0x4700 if i & 16 else 0) | (0x40 if i & 32 else 0)
    if pending:
        sw |= 0x8080
    short = kind in (2, 4)
    selectors = kind in (0, 2, 3, 4, 5)
    op = 0 if short else i % 2048
    ip = 0xcdef if short else 0x89abcdef
    dp = 0x5678 if short else 0x12345678
    cs = 0xffff if signs & 1 else 0x7fff
    ds = 0x8000 if signs & 2 else 0
    if selectors:
        fip, fdp = ip, dp
    else:
        # Sign extension from 48 bits, expressed as signed addresses.
        fip = -0x76543211 if signs & 1 else 0x7fff89abcdef
        fdp = -0x7fffedcba988 if signs & 2 else 0x12345678
        cs = ds = 0
    header = pack("<HHH", cw, sw, 0)
    wide = header + (pack("<Hqq", op, fip, fdp) if pending else bytes(18))
    narrow = header + (pack("<HIHxxIHxx", op, ip, cs, dp, ds) if pending else bytes(18))
    legacy = pack("<HHHHHHIHHIHH", cw, 65535, sw, 65535, 65535, 65535, ip, cs, op, dp, ds, 65535)
    masked = pack("<HH", cw | 63, sw & ~0x8080) + bytes(20)
    return wide + narrow + legacy + masked


def read(stream, kind, n):
    fields = stream.readline().split()
    if (len(fields) != 5 or fields[:4] != ["POINTERS", str(kind), str(n), str(int(kind >= 6))]
            or len(fields[4]) != 200):
        raise SystemExit(f"Invalid record in {stream.name} at {kind}/{n}")
    return bytes.fromhex(fields[4])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native")
    parser.add_argument("translated")
    args = parser.parse_args()
    out = csv.writer(sys.stdout, lineterminator="\n")
    out.writerow(("restore", "records", "different_records", "wide_fip", "wide_fdp", "other_fields"))
    layouts = ("FXRSTOR", "FXRSTOR64", "FLDENV14", "FLDENV28", "FRSTOR94", "FRSTOR108",
               "handler_return", "RtlRestoreContext_copy", "NtContinue_copy")
    errors = 0
    with open(args.native) as native, open(args.translated) as translated:
        for kind, name in enumerate(layouts):
            count = 256 + (262144 if kind == 1 else 0)
            differences = ip = dp = other = 0
            for n in range(count):
                a = read(native, kind, n)
                b = read(translated, kind, n)
                if a != expected(kind, n):
                    raise SystemExit(f"Native header disagrees with the model at {name}/{n}")
                differences += a != b
                ip += a[8:16] != b[8:16]
                dp += a[16:24] != b[16:24]
                other += a[:8] != b[:8] or a[24:] != b[24:]
            out.writerow((name, count, differences, ip, dp, other))
            errors += differences
        if native.read(1) or translated.read(1):
            raise SystemExit("Trailing pointer records")
    if errors:
        raise SystemExit(f"{errors} differing pointer records")


if __name__ == "__main__":
    main()
