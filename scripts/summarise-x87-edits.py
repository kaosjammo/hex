#!/usr/bin/env python3
"""Check the signal-frame oracle, then compare every resumed x87 image."""
import argparse
import csv
from pathlib import Path
from struct import pack
import sys


def expected(band, index):
    if band == "zero":
        return pack("<H", 0x40) + bytes(83)
    nested = band in ("nested", "nested_copy", "nt_nested", "apc_nested",
                      "apc_inner", "apc_reject", "apc_alert", "record_nested")
    inner = nested and index % 2
    seed = index // 2 + 96 * inner if nested else index
    top = seed % 8
    cw = 0x40 | (0, 0x200, 0x300)[seed // 8 % 3] | (seed // 24 % 4) << 10
    sw = top << 11
    if band in ("masks", "copy_masks", "nt_masks", "apc_masks", "record_masks"):
        mask, flags = divmod(seed, 64)
        cw |= mask
        sw |= flags | (0x4100 if seed % 2 else 0x0400)
        if flags & ~mask:
            sw |= 0x8080
    else:
        cw |= 63
        sw |= 0x4120 if seed % 2 else 0x0400
    tags = (1 << top) | (1 << ((top + 3) % 8))
    image = bytearray(pack("<HHB", cw, sw, tags))
    for slot in range(8):
        image.extend(pack("<QH", (1 << 63) + seed * 256 + slot,
                          (0xc001 if slot % 2 else 0x3ffe) + slot))
    if nested and not inner:
        image[5] ^= 0x40
    return image


def read(stream, number):
    fields = stream.readline().split()
    if len(fields) != 3 or fields[:2] != ["EDIT", str(number)] or len(fields[2]) != 170:
        raise SystemExit(f"Missing or invalid record {number} in {stream.name}")
    return bytes.fromhex(fields[2])


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("native", type=Path)
parser.add_argument("translated", type=Path)
args = parser.parse_args()
writer = csv.writer(sys.stdout, lineterminator="\n")
writer.writerow(("case", "records", "header_differences", "payload_differences"))
number = differences = 0
with args.native.open() as native, args.translated.open() as translated:
    for band, count in (
        ("access", 96), ("retry", 96), ("nested", 192), ("restore", 96),
        ("copy", 96), ("nested_copy", 192), ("reserved", 96),
        ("reserved_retry", 96), ("copy_retry", 96), ("zero", 96),
        ("masks", 4096), ("copy_masks", 4096),
        ("nt_direct", 96), ("nt_alert", 96), ("nt_copy", 96),
        ("nt_nested", 192), ("nt_retry", 96), ("nt_reject", 96),
        ("nt_masks", 4096),
        ("apc_direct", 96), ("apc_copy", 96), ("apc_chain", 96), ("apc_defer", 96),
        ("apc_nested", 192), ("apc_inner", 192), ("apc_reject", 192),
        ("apc_alert", 192), ("apc_masks", 4096),
        ("record", 96), ("record_copy", 96), ("record_nested", 192),
        ("record_retry", 96), ("record_masks", 4096),
    ):
        header = payload = 0
        for index in range(count):
            actual = read(native, number)
            if actual != expected(band, index):
                raise SystemExit(f"Unexpected native image in {band} at {index}")
            other = read(translated, number)
            header += actual[:5] != other[:5]
            payload += actual[5:] != other[5:]
            number += 1
        writer.writerow((band, count, header, payload))
        differences += header + payload
    if native.read(1) or translated.read(1):
        raise SystemExit("Extra records after the last copied context")
if differences:
    raise SystemExit("Restored x87 images differ")
