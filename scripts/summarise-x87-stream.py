#!/usr/bin/env python3
"""Check the MMX streaming store fixture against the Ryzen observations."""

from collections import Counter
import itertools
from pathlib import Path
import struct
import sys


def expected(mode, n, op, mask):
    pending = mask >= 256
    blocked = [mode != 0 and ((j < n) == (mode >= 3)) for j in range(8)]
    access = 2 if pending else int(any(blocked))
    offset = blocked.index(True) if access == 1 else 0
    # MOVNTQ commits the MMX tag change after its store. MASKMOVQ commits
    # it before checking the destination. Both wait for #MF first.
    entered = not pending and (op != 1 or access == 0)
    top = 0 if entered else mask & 7
    status = (0x8581 if pending else 0x0500) | (top << 11)
    tags = (0xa2aa if mask & 128 else 0xaaaa) if entered else 0xffbf
    slots = [bytes(range(j * 16, j * 16 + 8)) + b'\x00\x40' for j in range(8)]
    slots[5] = bytes(0xb9 if mask & (1 << j) else 0x39 for j in range(8)) + b'\x00\x40'
    data = slots[5 if op == 2 else 2]
    dest = bytearray(8)
    for j in range(8):
        if not blocked[j]:
            selected = op == 1 or mask & (1 << j)
            dest[j] = data[j] if not access and selected else 0xa5
    dest.extend(struct.pack('<HHH', 0x37e if pending else 0x37f, status, tags))
    dest.extend(b''.join(slots[top:] + slots[:top]))
    saved = status if access else 0
    return (f'STREAM {mode} {n} {op} {mask} {int(bool(access))} {access} {offset} '
            f'{saved:04x} 1 {dest.hex()}\n'), access


def main(native, translated):
    totals = [Counter() for _ in range(3)]
    with native.open() as reference, translated.open() as actual:
        for args in itertools.product(range(5), range(9), range(3), range(264)):
            line, access = expected(*args)
            if reference.readline() != line:
                raise SystemExit(f'Native result differs from the Ryzen profile at {args}')
            if actual.readline() != line:
                raise SystemExit(f'Translated result differs at {args}')
            totals[args[2]][access] += 1
        if reference.read() or actual.read():
            raise SystemExit('Extra records')
    print('operation,completed,write_faults,pending_exceptions')
    for op, counts in zip(('maskmovq', 'movntq', 'maskmovq_same_register'), totals):
        print(op, counts[0], counts[1], counts[2], sep=',')


if __name__ == '__main__':
    if len(sys.argv) != 3:
        raise SystemExit('Supply the native and translated stream outputs')
    main(Path(sys.argv[1]), Path(sys.argv[2]))
