#!/usr/bin/env python3
"""Infer an effective small-argument F2XM1 model on the native Ryzen.

Pass the path to exp-rounding.c compiled on Linux x86-64. The spectrum
locates a candidate multiplier. Only exact integer tests decide whether
a pair of constants is compatible with the sampled rounding intervals.
"""
from decimal import Decimal, getcontext
import subprocess
import sys

import numpy as np

getcontext().prec = 90
LN2 = Decimal(2).ln()
J = 1 << 63


def capture(m, step, n, cw=0x77f, exponent=16383 - 300):
    raw = subprocess.check_output([sys.argv[1], str(m), str(step), str(1 << n), str(cw), str(exponent)])
    if len(raw) != 8 << n:
        raise ValueError("short native sweep")
    return np.frombuffer(raw, dtype="<u8")


def residual(m, step, n, scale):
    # Keep the large integer terms separate. Float64 only accumulates
    # phase over the short sample and never rounds a full significand.
    values = capture(m, step, n)
    index = np.arange(1 << n, dtype=np.uint64)
    origin, stride = m * scale, step * scale
    phase = float(origin % 1) + index * float(stride % 1)
    floor = int(origin) + index * int(stride) + phase.astype(np.uint64)
    return (values - floor).astype(np.int64)


def estimate():
    # In the lower output binade the disagreement rate nearly doubles
    # when the intermediate product needs one more bit. Estimate where
    # m*K crosses 2^131, giving a rough frequency K / 2^64.
    lo, hi = J, 0x9c << 56
    for _ in range(29):
        m = (lo + hi) // 2
        rate = np.mean(abs(residual(m, 1, 16, 2 * LN2)))
        if rate > 0.018:
            hi = m
        else:
            lo = m
    freq = Decimal(1 << 67) / m
    # Stay in the upper output binade. Observing the product rounding
    # error only at output transitions creates sidebands at multiples
    # of ln(2). Resolve the nearest alias using the previous estimate.
    for shift, n in [(0, 20), (11, 20), (22, 20), (33, 20), (44, 17)]:
        step = 1 << shift
        data = residual(0xc0 << 56, step, n, LN2)
        peak = 1 + int(np.argmax(abs(np.fft.rfft(data))[1:]))
        phase = Decimal(peak) / len(data)
        candidates = []
        for side in (-phase, phase):
            for harmonic in range(-24, 25):
                v = side + LN2 * harmonic * step
                candidates.append((v + round(freq * step - v)) / step)
        freq = min(candidates, key=lambda candidate: abs(freq - candidate))
    return round(freq * (1 << 64))


def scaled_product(m, k):
    product = m * k
    shift = product.bit_length() - 68
    a, b = divmod(product, 1 << shift)
    half = 1 << (shift - 1)
    return (a + (b > half or (b == half and a % 2))) << shift


def interval(k, observations):
    # With the correction to the denominator too small to affect it,
    # the internal quotient in output ulps is round68(m*K)*scale/(2*C).
    # Directed and nearest outputs bound it to half an ulp. Relax the
    # midpoint endpoints conservatively, then test the survivor exactly.
    lo, hi = 1 << 67, (1 << 68) - 1
    for m, down, nearest, scale in observations:
        q = scaled_product(m, k)
        bound = down + nearest
        lo = max(lo, (q * scale + bound) // (bound + 1))
        hi = min(hi, (q * scale) // bound)
        if lo > hi:
            return None
    return lo, hi


def nearest_even(a, b):
    q, r = divmod(a, b)
    return q + (2*r > b or (2*r == b and q % 2))


def boundary(k, c):
    # Independent inputs near the transition out of the tiny range.
    # Work directly with unbounded integers, including the denominator
    # before rounding and the final quotient and remainder.
    start, step, n = 0x854ea0742de26d90, 0x67a49128d6ad3 >> 2, 14
    print("exponent,sign,inputs,nearest,down,up,towards_zero")
    for gap in (35, 34, 33, 32):
        for sign in (0, 1):
            exponent = (sign << 15) | (16383 - gap)
            actual = [capture(start, step, n, 0x37f | (rc << 10), exponent)
                      for rc in range(4)]
            misses = [0] * 4
            for i, results in enumerate(zip(*actual)):
                q = scaled_product(start + step*i, k)
                unit = 1 << (gap + 65)
                den = nearest_even(c*unit + (q if sign else -q), unit) * unit
                num = 2*q
                shift = den.bit_length() - num.bit_length()
                shift += int(num << shift < den)
                num <<= shift + 63
                floor, rem = divmod(num, den)
                ceil = floor + int(rem != 0)
                expect = (nearest_even(num, den), ceil if sign else floor,
                          floor if sign else ceil, floor)
                for rc in range(4):
                    misses[rc] += int(int(results[rc]) != expect[rc])
            print(-gap, sign, 1 << n, *misses, sep=",")


def working(x):
    """Round an unsigned integer to 68 significant bits, retaining its scale."""
    unit = 1 << max(0, x.bit_length() - 68)
    return nearest_even(x, unit) * unit


def polynomial(x, terms):
    # The coefficients are in units of 2^-67 with 26 extra fraction bits.
    # For x in [1/2,1), x squared is in units of 2^-128. Align each sum
    # at the scale of the product and round before discarding zeroes.
    acc = terms[-1]
    for base in reversed(terms[:-1]):
        term = working(acc * x)
        total = working((base << 128) + term)
        if total % (1 << 128):
            raise ValueError("inexact alignment")
        acc = total >> 128
    return acc >> 26


def predict(m, k, c, last):
    square = working(m*m)
    p = polynomial(square, (k << 26, 0xe87d6bda437afe244 << 20,
                            0x9be60d47a553a74bd << 12, last))
    q = polynomial(square, (c << 26, 0x96f2c97dddf7901af << 22,
                            0xea5c0005e3c9b59aa << 14, 1 << 72))
    n = working(m * p)
    output = []
    for sign in (0, 1):
        den = working((q << 66) + (n if sign else -n))
        shift = den.bit_length() - (2*n).bit_length()
        shift += int((2*n) << shift < den)
        num = (2*n) << (shift + 63)
        output.extend([num // den, nearest_even(num, den)])
    return output


def refine(k, c, path):
    # Input magnitudes were selected without reading any native results.
    # Exhaust all 262 candidates, intersecting the constraints from each
    # discriminating observation. No assumption about monotonicity of the
    # encoded quotient across an exponent transition is needed.
    first, last = 0xca971a0ec1c94135f, 0xca971a0ec1c941464
    candidates = set(range(first, last + 1))
    used = 0
    with open(path, encoding="ascii") as stream:
        inputs = sorted(int(line, 16) for line in stream)
    for m in inputs:
        if predict(m, k, c, first) == predict(m, k, c, last):
            continue
        measured = [int(capture(m, 1, 0, 0x37f | (rc << 10), (sign << 15) | 16382)[0])
                    for sign in (0, 1) for rc in (3, 0)]
        candidates = {z for z in candidates if predict(m, k, c, z) == measured}
        used += 1
    if len(candidates) != 1:
        raise SystemExit(f"Expected a unique final coefficient, found {len(candidates)}")
    print("first_hex,last_hex,filtered,distinguishing,candidates,matching_hex")
    print(f"{first:x},{last:x},{len(inputs)},{used},1,{candidates.pop():x}")


def main():
    centre = estimate()
    # Fresh strides and both output exponents. Exclude the narrow
    # transition where rounding might change the chosen exponent.
    obs = []
    for start, scale in [(0x80 << 56, 2), (0xc0 << 56, 1)]:
        step = 0x19ca8703de7ab
        down = capture(start, step, 13)
        nearest = capture(start, step, 13, 0x37f)
        obs.extend((start + i * step, int(d), int(n), scale)
                   for i, (d, n) in enumerate(zip(down, nearest)))
    radius = 128
    hits = []
    for k in range(centre - radius, centre + radius + 1):
        bounds = interval(k, obs)
        if bounds:
            hits.extend((k, c) for c in range(bounds[0], bounds[1] + 1))
    if len(hits) != 1:
        raise SystemExit(f"Expected a unique pair, found {len(hits)}")
    k, c = hits[0]
    for m, down, nearest, scale in obs:
        integer, rem = divmod(scaled_product(m, k) * scale, 2 * c)
        up = rem > c or (rem == c and integer % 2)
        if (integer, integer + up) != (down, nearest):
            raise SystemExit("Failed exact rounding check")
    if len(sys.argv) == 4 and sys.argv[2] == "--refine":
        return refine(k, c, sys.argv[3])
    if sys.argv[2:] == ["--boundary"]:
        return boundary(k, c)
    print("estimate_hex,radius,inputs,candidates,k_hex,c_hex")
    print(f"{centre:x},{radius},{len(obs)},{len(hits)},{k:x},{c:x}")


if __name__ == "__main__":
    main()
