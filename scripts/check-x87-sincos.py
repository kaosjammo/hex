#!/usr/bin/env python3
"""Check the fitted coefficients against native FSIN, FCOS and FSINCOS."""
from fractions import Fraction
from pathlib import Path
import re
import subprocess
import sys


def power(e):
    return Fraction(2) ** e


def unit(x, precision):
    e = x.numerator.bit_length() - x.denominator.bit_length()
    return power(e - (x < power(e)) + 1 - precision)


def nearest(x):
    u = unit(x, 68)
    return round(x / u) * u


def significands(x):
    units = x / unit(x, 64)
    return int(units), round(units)


def read_terms(name, size):
    src = Path(__file__).resolve().parents[1] / "crates/hex-charm/src/v2/x87/number/transcendental.rs"
    block = src.read_text().split(f"const {name}: [Magnitude; {size}] = [")[1].split("];")[0]
    terms = re.findall(r"Magnitude\((0x[\da-f_]+) << 59, (-?\d+)\)", block)
    if len(terms) != size:
        raise SystemExit(f"Missing {name} coefficients")
    return [(int(m, 16), power(int(e) - 67)) for m, e in terms]


def outputs(x, sine, terms, perturb=0):
    z = nearest(x * x)
    v = None
    for index in reversed(range(len(terms))):
        m, scale = terms[index]
        if index + 1 == abs(perturb):
            m += 1 if perturb > 0 else -1
        v = m * scale if v is None else nearest(m * scale - nearest(v * z))
    if sine:
        cube = nearest(x * z)
        return (significands(x - nearest(cube * v)),
                significands(x - nearest(x * nearest(z * v))),
                significands(x - nearest(z * nearest(x * v))))
    return (significands(1 - nearest(z * v)),)


def read_pair(row):
    if not re.fullmatch("[0-9a-f]{92}", row):
        raise SystemExit("Incomplete native output")
    if row[:20] != row[68:88] or row[24:44] != row[48:68] or int(row[20:24], 16) != int(row[88:], 16) + 0x800:
        raise SystemExit("Paired result or status disagrees with the scalar instructions")
    return int(row[4:20], 16), int(row[28:44], 16)


# Native examples sensitive to one unit changes in the first three
# coefficient magnitudes, in both directions at the given binary scale.
witnesses = [(0x3ffec73d48d622404f6b, 0x3ffeb326c97e5bcf4a7b),
             (0x3ffdeb29a16e798a32fa, 0x3ffebda860ecfbdac568)]
terms = [read_terms("SIN", 7), read_terms("COS", 8)]
inputs = [raw for pair in witnesses for raw in pair]
for gap in (1, 2):
    # Independent stride, entirely inside the interval without reduction.
    span = 0x490fc34427b127ee if gap == 1 else (1 << 63) - 1
    for i in range(4096):
        m = (1 << 63) + (2 * i + 1) * span // 8192
        inputs.append(((16383 - gap) << 64) + m)
payload = "".join(f"{raw & (2**64 - 1):x} {raw >> 64:x}\n" for raw in inputs)
rows = subprocess.check_output([sys.argv[1], "--probe"], input=payload, text=True).splitlines()
if len(rows) != 2 * len(inputs):
    raise SystemExit("Incomplete stream")
failures = [0, 0, 0, 0]
rejected = [set(), set()]
for i, raw in enumerate(inputs):
    x = (raw % 2**64) * power((raw >> 64) - 16383 - 63)
    obs = list(zip(read_pair(rows[2*i]), read_pair(rows[2*i+1])))
    for j, coeff in enumerate(terms):
        for k, result in enumerate(outputs(x, j == 0, coeff)):
            if result != obs[j]:
                failures[3*j + k] += 1
        if raw in witnesses[j]:
            for change in (-3, -2, -1, 1, 2, 3):
                if outputs(x, j == 0, coeff, change)[0] != obs[j]:
                    rejected[j].add(change)
print("inputs,sine_cube_first,sine_square_first,sine_linear_first,cosine,sine_perturbations_rejected,cosine_perturbations_rejected")
print(len(inputs), *failures, *map(len, rejected), sep=",")
if failures[0] or failures[3] or any(len(group) != 6 for group in rejected):
    raise SystemExit("Native rounding check failed")
