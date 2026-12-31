#!/usr/bin/env python3
"""Check indexed reduction guards and the exact fixed-point induction step."""
from z3 import And, BitVec, Ints, LShR, Not, Or, Solver, ULT, unsat

print("claim,checks,result")


def check(name, claims):
    for n, claim in enumerate(claims, 1):
        s = Solver()
        s.set(timeout=10000)
        s.add(Not(claim))
        if s.check() != unsat:
            raise SystemExit(f"Unproved {name} case {n}")
    print(f"{name},{n},proved")


raw = BitVec("raw", 64)
u = LShR(raw, 52)
check("input exponent and sign", [
    ULT(u - 1011, 26) == And(ULT(1010, u), ULT(u, 1037))
])
check("input multiple of 2^-12", [
    ((raw << (e + 24)) == 0) == ((raw & ((1 << (40 - e)) - 1)) == 0)
    for e in range(-12, 14)
])
se = BitVec("sign_exponent", 64)
check("accumulator exponent and sign", [
    ULT(se - 16359, 52) == And(ULT(16358, se), ULT(se, 16411))
])
check("accumulator multiple of 2^-24", [
    ((raw << (e + 25)) == 0) == ((raw & ((1 << (39 - e)) - 1)) == 0)
    for e in range(-24, 28)
])
check("exact conversion to double", [
    Or(raw << (e + 25) != 0, raw & 2047 == 0)
    for e in range(-24, 28)
])
# Inputs x and y are counted in units of 2^-12 and accumulator a in
# units of 2^-24. The strict sum bound is 2^53 such units, or 2^29.
a, x, y = Ints("a x y")
guard = And(0 < x, x < 2**26, 0 < y, y < 2**26, 0 < a, a < 2**52)
check("exact term and addition", [
    Or(Not(guard), And(term > 0, term < 2**52, a + term < 2**53))
    for term in (x * 4096, x * y, x * x)
])
check("next accumulator limit", [
    ULT(u, 1051) == ULT(raw, 1051 << 52)
])
