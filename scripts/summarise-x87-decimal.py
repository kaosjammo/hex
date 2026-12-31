#!/usr/bin/env python3
"""Compare FBLD and FBSTP with an integer model of the sampled Ryzen."""
import argparse
import csv
from struct import pack
import sys


def expected(band, n):
    if band == 0:
        mode, group = divmod(n // 256, 60)
        data = bytearray([0, 0x99, 0xff][group // 20] for _ in range(9))
        data.append(0x80 if group % 20 >= 10 else 0)
        data[group % 10] = n % 256
        sign = data[9] >> 7
        # The measured CPU accepts digits A to F at their place value.
        magnitude = sum((b // 16 * 10 + b % 16) * 100**i for i, b in enumerate(data[:9]))
        bits = magnitude.bit_length()
        significand = magnitude << (64 - bits)
        exponent = 16382 + bits if bits else 0
        remainder = 0
    else:
        mode = n // 512
        sign = n // 256 % 2
        significand = 16 * 10**18 + n % 256 - 128
        exponent = 16383 + 59
        magnitude, remainder = divmod(significand, 16)

    cw = 0x7f | (mode % 16 << 8)
    if mode & 16:
        cw &= ~1
    if mode & 32:
        cw &= ~32
    before = pack("<HHBQH", cw, 0x3800, 0x80, significand, exponent | sign << 15)
    nearest = remainder > 8 or (remainder == 8 and magnitude % 2 == 1)
    increment = (nearest, sign == 1, sign == 0, False)[mode // 4 % 4] and remainder != 0
    magnitude += increment
    if magnitude >= 10**18:
        if cw & 1:
            return "indefinite", before + pack("<HHB", cw, 1, 0) + bytes(7) + b"\xc0\xff\xff"
        return "suppressed", before + pack("<HHB", cw, 0xb881, 0x80) + b"Z" * 10
    sw = 0
    outcome = "exact"
    if remainder:
        sw = 0x20 | (0x200 if increment else 0)
        outcome = "rounded"
        if not cw & 32:
            sw |= 0x8080
            outcome = "pending_precision"
    digits = bytes.fromhex(f"{magnitude:018d}")[::-1] + bytes([sign << 7])
    return outcome, before + pack("<HHB", cw, sw, 0) + digits


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native", type=argparse.FileType("rb"))
    parser.add_argument("translated", type=argparse.FileType("rb"))
    args = parser.parse_args()
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow(("input", "outcome", "records", "differences"))
    errors = 0
    for band, (label, size) in enumerate((("packed", 245760), ("extended", 32768))):
        counts = {}
        for n in range(size):
            outcome, record = expected(band, n)
            line = f"DECIMAL {band} {n} {record.hex()}\n".encode()
            native = args.native.readline()
            if native != line:
                sys.exit(f"Unexpected native record at {band}/{n}: {native!r}, expected {line!r}")
            translated = args.translated.readline()
            if not translated.startswith(f"DECIMAL {band} {n} ".encode()):
                sys.exit(f"Missing or misordered translated record at {band}/{n}")
            row = counts.setdefault(outcome, [0, 0])
            row[0] += 1
            if translated != native:
                row[1] += 1
                errors += 1
        for outcome, row in counts.items():
            writer.writerow((label, outcome, *row))
    if args.native.read(1) or args.translated.read(1):
        sys.exit("Unexpected trailing records")
    if errors:
        sys.exit(f"{errors} differing decimal records")


if __name__ == "__main__":
    main()
