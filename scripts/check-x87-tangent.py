#!/usr/bin/env python3
"""Check one-coefficient perturbations using an independent rational evaluator."""
from fractions import Fraction
import subprocess
import sys


def power(e):
    return Fraction(2) ** e


def exponent(x):
    e = x.numerator.bit_length() - x.denominator.bit_length()
    return e - (abs(x) < power(e))


def nearest(x):
    unit = power(exponent(x) - 67)
    return round(x / unit) * unit


def evaluate(x, varied=None, delta=0):
    # Signed integer coefficients followed by the power of their low bit.
    p = [(0xb9f25a5eef7c79a2c, -67), (-0xcc3a370aa4a789270, -70),
         (0xbae23c0c0df90b4e9, -75), (-0xafa1f16e6fb500d11, -82),
         (0xb6a503b056eb13db4, -92)]
    q = [p[0], (-0xaf0574ac9e2788b64, -68), (0xa36f5651e07ee2670, -72),
         (-0x9978effe48a95ac2f, -78), (0x80000000000000000, -86)]
    z = nearest(x * x)

    def polynomial(name, terms):
        acc = 0
        for i in reversed(range(len(terms))):
            m, e = terms[i]
            if f"{name}{i}" == varied:
                m += delta
            acc = nearest(m * power(e) + nearest(acc * z))
        return acc

    ratio = nearest(x * polynomial("P", p)) / polynomial("Q", q)
    units = ratio / power(exponent(ratio) - 63)
    return int(units), round(units)


# Each pair distinguishes a change by -1 and +1 in the signed coefficient
# with the listed exponent held fixed. Inputs are positive and below pi/4.
probes = {
    "P1": (0x3ffddc4abffd0985e302, 0x3ffec6bfc02e72265608),
    "P2": (0x3ffe9881e5c1f45985ac, 0x3ffe93604a4a4de40e41),
    "P3": (0x3ffec524a467de02e9b4, 0x3ffec90c4479fce71292),
    "P4": (0x3ffeabfec3b100bcca53, 0x3ffde428acc898f7d9c0),
    "Q1": (0x3ffec6cc3b66b356443d, 0x3ffeac815308065c1bde),
    "Q2": (0x3ffeb00ea65011b511aa, 0x3ffebcf8b5fa3286115a),
    "Q3": (0x3ffde2e74e324f006037, 0x3ffe9c08fe26bdb110a4),
    "Q4": (0x3ffeb78160c75debe6d0, 0x3ffebe017d948e98818a),
}

inputs = [(name, step, raw & (2**64 - 1), raw >> 64)
          for name, pair in probes.items() for step, raw in zip((-1, 1), pair)]
payload = "".join(f"{m:x} {e:x}\n" for _, _, m, e in inputs)
native = subprocess.check_output([sys.argv[1], "--probe"], input=payload, text=True)
print("term,delta,input,native_down,native_nearest,changed_down,changed_nearest")
for (name, step, m, e), row in zip(inputs, native.splitlines(), strict=True):
    x = m * power(e - 16383 - 63)
    observed = tuple(int(v, 16) for v in row.split())
    changed = evaluate(x, name, step)
    if evaluate(x) != observed or changed == observed:
        raise SystemExit(f"Failed to distinguish {name} {step:+d} on {m:x}")
    print(f"{name},{step},{e:04x}{m:016x}," + ",".join(f"{v:016x}" for v in observed + changed))
