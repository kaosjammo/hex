#!/usr/bin/env python3
"""Derive a polynomial correction from log-rounding.c on the reference Ryzen.

Each residual is in units of 2**(-shift). Model it as an odd function
starting at degree three. The Chebyshev basis keeps the columns small.
Only use data from native FYL2XP1, without consulting any HEX outputs.
"""
import sys
from decimal import Decimal
import numpy as np
from numpy.polynomial import Polynomial, Chebyshev
from numpy.polynomial.chebyshev import chebvander

limit = 0.171573
t, residual, shift = np.loadtxt(sys.stdin, skiprows=1, delimiter=",").T
if len(t) < 10000 or not np.all((t > 0) & (t <= limit)):
    raise SystemExit("Insufficient or invalid observations")

u = t / limit
design = chebvander(2 * u**2 - 1, 7) * (u**3 * np.exp2(shift - 68))[:, None]
fit = np.linalg.lstsq(design, residual, rcond=None)[0]
# The last rounding obscures everything within half a step. Refine
# against points outside that interval, with a bounded iteration count.
for _ in range(35):
    error = design @ fit - residual
    mask = abs(error) > 0.5
    if mask.sum() < len(fit):
        break
    excess = error[mask] - np.sign(error[mask]) * 0.5
    fit -= 0.95 * np.linalg.lstsq(design[mask], excess, rcond=None)[0]

# HEX evaluates 2*t^3*P(t^2) in units of 2^-126. Strip off 2*t^3
# and scale the remaining polynomial from units of 2^-68. Keep eight
# significant decimal digits so small BLAS differences are immaterial.
coeff = Chebyshev(fit, domain=[0, limit**2]).convert(kind=Polynomial).coef
for i, value in enumerate(coeff):
    delta = value * 2**57 / limit**3
    magnitude = int(Decimal(f"{abs(delta):.7e}"))
    print(f"    c[{i}] {'+=' if delta > 0 else '-='} {magnitude:_};")
