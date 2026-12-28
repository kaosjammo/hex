#!/usr/bin/env python3
"""Check the 100-tick OpenTTD 16.0 Stage 2 fixture, independently of Wine."""
import datetime
import lzma
import struct
import sys
from pathlib import Path

save = Path(sys.argv[1]).read_bytes()
assert save[:8] == b"OTTX\x01\x70\x00\x00", "expected OpenTTD 16.0 LZMA save"
data = lzma.decompress(save[8:])


def gamma(pos):
    """OpenTTD uses high prefix bits to encode the number of extra bytes."""
    value = data[pos]
    pos += 1
    mask = 0x80
    extra = 0
    while value & mask:
        value ^= mask
        mask >>= 1
        extra += 1
    assert extra <= 4
    for _ in range(extra):
        value = value * 256 + data[pos]
        pos += 1
    return value, pos


def table(tag):
    marker = tag + b"\x03"
    assert data.count(marker) == 1
    pos = data.index(marker) + len(marker)
    rows = []
    while True:
        length, pos = gamma(pos)
        if length == 0:
            break
        rows.append(data[pos:pos + length - 1])
        pos += length - 1
    return rows[0], [row for row in rows[1:] if row]


header, maps = table(b"MAPS")
assert b"dim_x" in header and b"dim_y" in header
width, height = struct.unpack(">II", maps[0])
assert width == height == 64
header, dates = table(b"DATE")
assert header.startswith(b"\x05\x04date\x04\x0adate_fract\x08\x0ctick_counter\x05\x0ceconomy_date")
day, fraction, ticks, economy_day, economy_fraction = struct.unpack_from(">I H Q I H", dates[0])
# OpenTTD's year zero is a leap year. The fixture starts on 1 January 1950.
date = datetime.date.fromordinal(day - 365)
elapsed = (date - datetime.date(1950, 1, 1)).days * 74 + fraction
assert elapsed == 100 and (day, fraction) == (economy_day, economy_fraction)
towns = len(table(b"CITY")[1])
industries = len(table(b"INDY")[1])
assert towns and industries
print(f"{width}x{height}, {towns} towns, {industries} industries, tick counter {ticks}")
print(f"Calendar and economy {date}, fraction {fraction}/74, elapsed {elapsed} ticks")
