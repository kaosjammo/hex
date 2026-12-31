#!/usr/bin/env python3
"""Local invariants for the unsigned magnitude steps in emit_cold_div.

The input high word is already below the non-zero divisor. This checks
the digit size and register bounds, assuming ordinary unsigned division
and remainder. The full-width check models the carry and subtraction.
It does not cover sign handling, register allocation or trap delivery.
"""
from z3 import (And, BitVecVal, BitVecs, Concat, Extract, If, Ints, LShR, Not, Or,
                Solver, UGE, ULT, ZeroExt, sat, unsat)


def verify(solver, bits, claim):
    if solver.check() != sat:
        raise SystemExit("Empty assumptions")
    result = solver.check(Not(claim))
    print(f"{bits},{result}")
    if result != unsat:
        raise SystemExit(solver.reason_unknown() if result != sat else str(solver.model()))


def limb(bits):
    # If n < d * radix, floor(n/d) fits one digit. The product
    # floor(n/d) * d cannot exceed n, so MSUB is exact too.
    rem, divisor, digit = Ints("rem divisor digit")
    radix = 1 << bits
    s = Solver()
    s.add(0 <= rem, rem < divisor, divisor < (1 << (64 - bits)),
          0 <= digit, digit < radix)
    n = rem * radix + digit
    verify(s, bits, And(0 <= n, n < 1 << 64, n < divisor * radix))


def single_bit():
    rem, lo, divisor = BitVecs("rem lo divisor", 64)
    s = Solver()
    s.add(ULT(rem, divisor))
    # ADDS and ADCS shift a pair and retain the outgoing bit in C.
    shifted = rem + rem + LShR(lo, 63)
    carry = LShR(rem, 63) == 1
    take = Or(carry, UGE(shifted, divisor))
    r = If(take, shifted - divisor, shifted)
    q = lo + lo + If(take, BitVecVal(1, 64), BitVecVal(0, 64))
    # Reference step in 65 bits.
    n = Concat(rem, Extract(63, 63, lo))
    d = ZeroExt(1, divisor)
    expected = If(UGE(n, d), n - d, n)
    # Losing the 65th bit must be detectable.
    if s.check(carry, ULT(shifted, divisor), UGE(n, d)) != sat:
        raise SystemExit("Missing carry counterexample")
    verify(s, 1, And(ZeroExt(1, r) == expected, ULT(r, divisor),
                     Extract(63, 1, q) == Extract(62, 0, lo),
                     (Extract(0, 0, q) == 1) == UGE(n, d)))


print("digit_bits,counterexample")
limb(32)
limb(16)
single_bit()
