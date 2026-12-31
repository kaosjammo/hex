#!/usr/bin/env python3
"""Check six native FPATAN witnesses and both neighbours of each fitted term.

Read the output of angle_coefficients --nocapture. Compute the positive
primary angle with exact fractions between explicit rounding operations.
"""
from fractions import Fraction
import sys
from x87_atan import coefficients


def step(x):
    e = x.numerator.bit_length() - x.denominator.bit_length()
    return Fraction(2)**(e - (x < Fraction(2)**e) - 67)


def nearest(x):
    unit = step(x)
    return round(x / unit) * unit


def horner(z, terms):
    value = terms[-1]
    for c in reversed(terms[:-1]):
        value = nearest(c + nearest(value * z))
    return value


def predict(raw, cw, terms):
    r = Fraction(raw, 1 << 64)
    z = nearest(r * r)
    cube = nearest(z * r)
    p, q = horner(z, terms[:8]), horner(z, terms[8:])
    angle = r - nearest(nearest(cube * p) / q)
    scaled = angle * (1 << 64)
    if not 1 << 63 <= scaled < 1 << 64:
        raise ValueError("Expected a primary angle in [0.5, 1)")
    m = round(scaled) if cw == 0x37f else int(scaled)
    return (0x3ffe << 64) | m, 0x3820 | ((m > scaled) << 9)


def differences(terms):
    return sum(predict(*key, terms) != expected for key, expected in records.items())


records = {}
for line in sys.stdin:
    if line.startswith("ANGLE "):
        x, cw, result, status = (int(v, 16) for v in line.split()[1].split(","))
        if cw not in (0x37f, 0x77f) or (x, cw) in records:
            raise ValueError("Unexpected or duplicate measurement")
        records[x, cw] = result, status
terms = coefficients("P") + coefficients("Q")
if len(records) != 12 or len({x for x, _ in records}) != 6 or differences(terms):
    raise SystemExit("Expected six matching native ratios in both rounding modes")
print("coefficient,measurements,lower_differences,higher_differences")
for i, value in enumerate(terms[:-1]):
    counts = [differences(terms[:i] + [value + d * step(value)] + terms[i+1:]) for d in (-1, 1)]
    name = "PQ"[i // 8] + str(i % 8)
    if not all(counts):
        raise SystemExit(f"Missing witness for {name}")
    print(name, len(records), *counts, sep=",")
