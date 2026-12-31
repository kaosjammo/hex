#!/usr/bin/env python3
"""Fit an odd approximation to native FPATAN intervals on [0, 1].

Pipe the Linux atan-rounding probe's --fit output into this script.
This reproduces the historical degree-26 fit used through revision 38.
The current rational model is checked by check-x87-atan.py.
"""
import sys
from decimal import Decimal, getcontext
import numpy as np

getcontext().prec = 96
PI = Decimal("3.141592653589793238462643383279502884197169399375105820974944592307816406286208998628034825342117068")
SCALE = 1 << 180
TERMS = 27


def atan(x):
    if x > Decimal("0.5"):
        return PI / 4 - atan((1 - x) / (1 + x))
    z = x * x
    v = 0
    for j in reversed(range(180)):
        v = Decimal(1) / (2 * j + 1) - v * z
    return x * v


def cosine(x):
    v = 0
    for j in reversed(range(1, 56)):
        v = 1 - v * x * x / (2 * j * (2 * j - 1))
    return v


def reference(n=64):
    # Chebyshev coefficients of (x - atan x)/x³, with argument 2x² - 1.
    result = [0] * n
    for i in range(n):
        t = cosine(PI * (2 * i + 1) / (2 * n))
        x = ((1 + t) / 2).sqrt()
        v = (1 - atan(x) / x) / (x * x)
        a, b = Decimal(1), t
        for j in range(n):
            result[j] += v * a
            a, b = b, 2 * t * b - a
    return [v * (2 if j else 1) / n for j, v in enumerate(result)]


def power_basis(coeff):
    # T(k+1) = (4z - 2)T(k) - T(k-1).
    result = [Decimal(0)] * len(coeff)
    a, b = [1], [-1, 2]
    for c in coeff:
        for j, v in enumerate(a):
            result[j] += c * v
        w = [0] * (len(b) + 1)
        for j, v in enumerate(b):
            w[j] -= 2 * v
            w[j + 1] += 4 * v
        for j, v in enumerate(a):
            w[j] -= v
        a, b = b, w
    return result


def nearest68(x):
    unit = 1 << (x.bit_length() - 68)
    q, r = divmod(x, unit)
    return (q + (2 * r > unit or (2 * r == unit and q % 2))) * unit


def angle(x):
    # Fixed-point reference. Use the addition identity above one half.
    if x * 2 > SCALE:
        return int(PI * SCALE / 4) - angle((SCALE - x) * SCALE // (SCALE + x))
    z = x * x // SCALE
    p = 0
    for i in reversed(range(42)):
        p = SCALE // (2 * i + 1) - p * z // SCALE
    return x * p // SCALE


def intervals():
    for index, line in enumerate(sys.stdin):
        gap, raw, exponent, down, near = line.split()
        gap, raw = int(gap), int(raw, 16)
        if gap != index // 32768 + 1 or raw != (1 << 63) + (index % 32768) * (((1 << 63) - 1) // 32768) + 0x817639:
            raise ValueError("Unexpected probe input")
        x = raw << (180 - 63 - gap)
        u = 1 << (180 + int(exponent) - 16383 - 63)
        t = angle(x)
        c = x - t
        # Directed and nearest results locate the pre-pack result within
        # a half step. Account for ties when rounding the cubic correction.
        edge = int(down, 16) + int(near, 16)
        step = 1 << (c.bit_length() - 68)

        def limit(i):
            return i * (u // 2) - t + (1 if i % 4 == 1 else -1) * (step // 2)

        # First-order change in the correction due to rounding x² and x³.
        z = nearest68(x * x // SCALE)
        cube = nearest68(z * x // SCALE)
        base = c * SCALE**2 // (x * x // SCALE * x)
        slope = (x * SCALE // (SCALE + z) - t) // 2 + c
        delta = -slope * (z * SCALE - x * x) // (x * x)
        noise = c - cube * base // SCALE - delta
        scale = SCALE >> 68
        yield x / SCALE, limit(edge) / scale, limit(edge + 1) / scale, noise / scale


def fit():
    ref = reference()
    x, lo, hi, noise = np.array(list(intervals())).T
    if len(x) != 6 * 32768:
        raise ValueError("Incomplete input stream")
    tail = [0] * TERMS + [float(v * 2**68) for v in ref[TERMS:]]
    arg = 2 * x * x - 1
    offset = np.polynomial.chebyshev.chebval(arg, tail) * x**3 + noise
    basis = np.polynomial.chebyshev.chebvander(arg, TERMS - 1) * x[:, None]**3
    # Eliminate the last coefficient to keep atan(1) at pi/4.
    matrix = basis[:, :-1] - basis[:, -1:]
    offset -= sum(tail) * basis[:, -1]
    target = (lo + hi) / 2 - offset
    half = (hi - lo) / 2
    coeff = np.linalg.lstsq(matrix, target, rcond=None)[0]
    for iteration in range(20):
        residual = matrix @ coeff - target
        margin = .001 * .75**iteration
        distance = abs(residual) - half + margin * x**2
        bad = distance > 0
        if np.sum(bad) <= TERMS:
            break
        # Compensate for the small cubic multiplier at low ratios, then
        # reduce the influence of outliers after the first five passes.
        weight = 1 / np.maximum(.08, x[bad])**1.7
        if iteration >= 5:
            weight /= np.sqrt(np.maximum(.003, distance[bad]))
        correction = -distance[bad] * np.sign(residual[bad])
        delta = np.linalg.lstsq(matrix[bad] * weight[:, None], correction * weight, rcond=None)[0]
        coeff += delta * .88
    # Keep the fit insensitive to small differences in the BLAS backend.
    coeff = np.round(coeff, 6)
    coeff = np.append(coeff, -sum(tail) - sum(coeff))
    result = [v - Decimal(float(w)) / Decimal(2**68) for v, w in zip(ref, coeff)]
    for i, v in enumerate(power_basis(result)):
        value = round(v * (1 << 126)) * (-1)**i
        if not 0 < value < 1 << 126:
            raise ValueError("Unexpected polynomial coefficient")
        print(f"    0x{value:032x},")


if __name__ == "__main__":
    fit()
