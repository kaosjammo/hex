#!/usr/bin/env python3
"""Check x87 fault precedence, state at delivery, resumption and store bytes."""
import argparse
import csv
import re
import sys
from collections import Counter
from itertools import zip_longest

OPS = """fwait fld64 fld80 fadd64 fldcw fldenv frstor fstp32 fstp64 fstp80
fistp32 fisttp32 fbstp fnstcw fnstsw fnstenv fnsave fxsave64 fxrstor64
movq_load movq_store cvtpi2ps cvtpd2pi fbld fst32 fst64 fist16 fist32
fistp16 fistp64 fisttp16 fisttp64""".split()
WIDTH = {7: 4, 8: 8, 9: 10, 10: 4, 11: 4, 12: 10, 24: 4, 25: 8,
         26: 2, 27: 4, 28: 2, 29: 8, 30: 2, 31: 8}
FLAGS = [63, 127, 3, 6, 12, 24, 48] + [0] * 7
MODES = ['inaccessible', 'read_only', 'writable', 'retry']
SENTINEL = 'a5' * 16


def cases():
    for mode in range(len(MODES)):
        for op in range(len(OPS)):
            if mode and op not in WIDTH:
                continue
            for n in range(448 if mode == 3 else 0, 896 if op else 8192):
                yield mode, op, 0, n
            if mode < 2:
                for split in range(1, WIDTH.get(op, 0)):
                    for n in range(0, 896, 64):
                        yield mode, op, split, n


def codes(pending, stack):
    # Linux x86-64 si_code groups denormal with underflow. Check HEX's
    # separate NTSTATUS contract independently. Linux cannot certify it.
    linux = next(value for mask, value in ((1, 7), (4, 3), (8, 4), (18, 5), (32, 6))
                 if pending & mask)
    windows = (0xc0000092 if stack else 0xc0000090, 0xc000008d, 0xc000008e,
               0xc0000091, 0xc0000093, 0xc000008f)
    return linux, windows[(pending & -pending).bit_length() - 1]


def check(key, native, guest):
    mode, op, split, n = key
    cw = 0x340 | ((n if op else n >> 6) & 63)
    sw = 0x3f00 | (FLAGS[n // 64] if op else (n & 63) | ((n >> 6) & 64))
    pending = sw & ~cw & 63
    if pending:
        sw |= 0x8080
    tag = 0 if op and n // 64 == 8 else 128
    header = f'{cw:04x}{sw:04x}{tag:02x}'
    if pending and op not in (13, 14, 15, 16, 17, 18, 21):
        kind = 2
        details = codes(pending, sw & 64)
    elif op and mode != 2:
        kind = 1
        write = op in WIDTH or 13 <= op <= 17 or op == 20
        offset = 511 if op in (17, 18) else 0
        details = [offset << 8 | write] * 2
    else:
        kind, details = 0, (0, 0)
    for line, detail, label in zip((native, guest), details, ('native', 'guest')):
        fields = line.split()
        prefix = ['PRIORITY', *map(str, key), str(kind), f'{detail:08x}', header if kind else '0' * 10]
        if len(fields) != 10 or fields[:8] != prefix:
            raise ValueError(f'{label} expected {" ".join(prefix)}, got {line.strip()}')
        after, data = fields[8:]
        if not re.fullmatch('[0-9a-f]{10}', after) or not re.fullmatch('[0-9a-f]{32}', data):
            raise ValueError(f'{label} malformed output')
        if (kind and mode != 3) or not op:
            if (after, data) != (header, SENTINEL):
                raise ValueError(f'{label} fault or wait changed state or memory')
        if label == 'native':
            reference = after, data
        elif (after, data) != reference:
            raise ValueError(f'guest {(after, data)} differs from native {reference}')
    return kind, reference


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('native', 'guest'):
        parser.add_argument(name, type=argparse.FileType('r'))
    args = parser.parse_args()
    totals = {}
    writable = {}
    for i, (key, native, guest) in enumerate(zip_longest(cases(), args.native, args.guest), 1):
        if None in (key, native, guest):
            sys.exit(f'Wrong record count at line {i}')
        try:
            kind, result = check(key, native, guest)
            if key[0] == 2:
                writable[key[1:]] = result
            if key[0] == 3 and result != writable[key[1:]]:
                raise ValueError('retry differs from an uninterrupted store')
        except ValueError as err:
            sys.exit(f'Line {i}, case {key} {err}')
        totals.setdefault(key[:2], Counter())[kind] += 1
    out = csv.writer(sys.stdout, lineterminator='\n')
    out.writerow(('destination', 'instruction', 'no_trap', 'access_fault', 'pending_fault', 'total'))
    for (mode, op), counts in totals.items():
        out.writerow((MODES[mode], OPS[op], counts[0], counts[1], counts[2], sum(counts.values())))


if __name__ == '__main__':
    main()
