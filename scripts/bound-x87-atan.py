#!/usr/bin/env python3
"""Bound the real rational approximation error of the FPATAN correction on [0, 1].

This checks the constants in HEX with exact rational arithmetic, independent
of the native fitting data. It excludes machine rounding and range reduction.
"""
from fractions import Fraction
from math import comb
from x87_atan import coefficients

p, q = coefficients("P"), coefficients("Q")

# F(z) = integral from 0 to 1 of u²/(1+zu²) du. Expand the reciprocal
# using the geometric ratio (1-zu²)/2, which is between 0 and 1/2.
# The remainder after n+1 terms is at most 2^(-n-1)/3 after integration.
n = 84
tail = Fraction(1, 3 << (n + 1))
degree = n + len(q)
power = [Fraction(0)] * (degree + 1)
for i in range(n + 1):
    numerator = sum(comb(k, i) << (n - k) for k in range(i, n + 1))
    ref = Fraction((-1)**i * numerator, (2*i + 3) << (n + 1))
    for j, term in enumerate(q):
        power[i + j + 1] += ref * term
for j, term in enumerate(p):
    power[j + 1] -= term


# Convert z(F_n Q - P) and Q to the same Bernstein basis. Since the
# denominator coefficients are positive, the ratio is a convex combination
# of corresponding coefficient ratios. Bisect by de Casteljau as needed.
def bernstein(terms):
    return [sum(terms[i] * Fraction(comb(k, i), comb(degree, i))
                for i in range(min(k + 1, len(terms)))) for k in range(degree + 1)]


def halves(row):
    left, right = [row[0]], [row[-1]]
    while len(row) > 1:
        row = [(a + b) / 2 for a, b in zip(row, row[1:])]
        left.append(row[0])
        right.append(row[-1])
    return left, right[::-1]


def certify(num, den, depth):
    ratios = [abs(a) / b for a, b in zip(num, den)]
    bound = max(ratios) + tail
    limit = Fraction(1, 1 << 68)
    if bound <= limit:
        return 1, bound
    if depth == 0 or max(ratios[0], ratios[-1]) + tail > limit:
        raise SystemExit(f"Could not certify interval, upper bound {float(bound * 2**68):.8g} units")
    a, b = halves(num)
    c, d = halves(den)
    i, u = certify(a, c, depth - 1)
    j, v = certify(b, d, depth - 1)
    return i + j, max(u, v)


count, bound = certify(bernstein(power), bernstein(q), 12)
print("numerator_terms,denominator_terms,reference_degree,subintervals,upper_bound_in_units_of_2^-68")
# Round up for the displayed decimal as well.
scaled = bound * (1 << 68) * 10**6
print(len(p), len(q), n, count, f"{-(-scaled.numerator // scaled.denominator) / 10**6:.6f}", sep=",")
