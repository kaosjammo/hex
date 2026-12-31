#!/usr/bin/env python3
"""Test the local sensitivity of the FYL2X model on native witnesses.

Read COEFF rows from logarithm_coefficients --nocapture. Fraction keeps
rational arithmetic exact between the explicit 68-bit rounding points.
"""
from decimal import Decimal, getcontext
from fractions import Fraction
from pathlib import Path
import re
import sys

getcontext().prec = 90
source = Path(__file__).resolve().parents[1] / "crates/hex-charm/src/v2/x87/number/transcendental.rs"
rust = source.read_text()
J = 1 << 63


def coefficients(name):
    body = rust.split(f"const LOG_{name}:")[1].split("];")[0]
    return [(int(m, 16), int(e)) for m, e in
            re.findall(r"Magnitude\((0x[0-9a-f_]+) << 59, (-?\d+)\)", body)]


def exponent(x):
    e = x.numerator.bit_length() - x.denominator.bit_length()
    return e - (x < Fraction(2)**e)


def nearest(x):
    step = Fraction(2)**(exponent(x) - 67)
    return round(x / step) * step


def horner(z, terms):
    value = terms[-1]
    for c in reversed(terms[:-1]):
        value = nearest(c - nearest(value * z))
    return value


scale = nearest(Fraction(2 / Decimal(2).ln()))


def predict(x, y, terms):
    t = nearest(Fraction(x - J, x + J))
    z = nearest(t * t)
    linear = nearest(t * scale)
    p = horner(z, terms[:4])
    q = horner(z, terms[4:] + [Fraction(1)])
    correction = nearest(nearest(nearest(linear * z) * p) / q)
    product = nearest(linear + correction) * Fraction(y, J)
    e = exponent(product)
    return ((e + 16383) << 64) | int(product * Fraction(2)**(63 - e))


def differences(values):
    terms = [Fraction(m) * Fraction(2)**(e - 67) for m, e in values]
    return sum(predict(x, y, terms) != expected for x, y, expected in records)


records = []
for line in sys.stdin:
    if line.startswith("COEFF "):
        x, y, result, status = line.split()[1].split(",")
        if status != "3820":
            raise ValueError("Unexpected status word")
        records.append((int(x, 16), int(y, 16), int(result, 16)))
p, q = coefficients("P"), coefficients("Q")
if len(set(records)) != 10 or len(records) != 10 or len(p) != 4 or len(q) != 4:
    raise ValueError("Incomplete input")
if differences(p + q):
    raise ValueError("Base coefficients differ from native results")
print("term,significand,exponent,witnesses,one_step_down_differences,one_step_up_differences")
for i, (m, e) in enumerate(p + q):
    counts = []
    for delta in (-1, 1):
        changed = p + q
        changed[i] = (m + delta, e)
        counts.append(differences(changed))
    if not all(counts):
        raise ValueError(f"Undetected change to coefficient {i}")
    print(f"{'PQ'[i // 4]}{i % 4},{m:017x},{e},{len(records)},{counts[0]},{counts[1]}")
