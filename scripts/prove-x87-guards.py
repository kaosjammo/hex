#!/usr/bin/env python3
"""Local guard equivalences and bounds for the adaptive arithmetic and comparison paths."""
from z3 import (And, BitVec, BitVecs, BV2Int, Concat, Extract, If, Implies, Ints, LShR, Not, Or,
                RotateRight, Solver, ULT, unsat)


def check(name, claims):
    for n, claim in enumerate(claims, 1):
        solver = Solver()
        solver.set(timeout=10000)
        solver.add(Not(claim))
        if solver.check() != unsat:
            raise SystemExit(f"Unproved {name} case {n}")
    print(f"{name},{n},proved")


print("claim,checks,result")
for width, fraction in [(32, 23), (64, 52)]:
    bits = BitVec("bits", width)
    top = width - 2
    middle = Extract(top, top, bits ^ (bits << 1)) == 1
    exponent = LShR(bits & ((1 << (width - 1)) - 1), fraction)
    quarter = 1 << (width - fraction - 3)
    zero = (bits << 1) == 0
    check(f"binary{width} dispatch", [
        middle == And(ULT(quarter - 1, exponent), ULT(exponent, 3 * quarter)),
        zero == Or(bits == 0, bits == 1 << (width - 1)),
        # At exponent E the spacing is 2^(E-1) least subnormals.
        # The largest result needs at most one additional exponent.
        Or(Not(middle), And(ULT(fraction, exponent), ULT(exponent + 1, 4 * quarter - 1))),
    ])

a, b = BitVecs("a b", 64)


def raw_input(x, base):
    return And(ULT(base - 1, LShR(x, 52)), ULT(LShR(x, 52), base + 32),
               (x & 0xffffffff) == 0)


def rotated(x, base):
    return RotateRight(x, 32) - (base << 20)


check("positive pair", [
    (LShR(rotated(a, base) | rotated(b, base), 25) == 0)
    == And(raw_input(a, base), raw_input(b, base))
    for base in (1000, 1008)
])
x, y = Ints("x y")
# Align the two positive integer significands at the smaller exponent.
sizes = And(2**20 <= x, x < 2**21, 2**20 <= y, y < 2**21)
check("sum fits binary64", [
    Or(Not(sizes), x * (1 << gap) + y < 2**53) for gap in range(32)
])
check("product fits binary64", [Or(Not(sizes), x * y < 2**42)])
check("square fits binary64", [Or(x < 2**25, x >= 2**26, x * x < 2**52)])
# Clearing the low 27 bits leaves at most 26 significant bits. Check
# the packed significands and both 16-bit exponents on the success path.
e = LShR(a, 52)
result = And(ULT(0, e), ULT(e, 2047), (a & ((1 << 27) - 1)) == 0)
ext = e + 15360
packed = ext | (ext << 16)
check("binary80 payload pair", [
    Or(Not(result), claim) for claim in (
        ((a << 11) | (1 << 63)) == (((a & ((1 << 52) - 1)) + (1 << 52)) << 11),
        Extract(15, 0, packed) == Extract(15, 0, e - 1023 + 16383),
        Extract(31, 16, packed) == Extract(15, 0, e - 1023 + 16383),
    )
])

# The square prefix tests two neighbouring bits of the shifted XOR.
# A separate cold check admits signed zero. Exponent limits here refer
# to the rounded product and sums, not to an extended intermediate.
for width, fraction in [(32, 23), (64, 52)]:
    bits = BitVec("operand", width)
    top = width - 2
    change = bits ^ (bits << 1)
    middle = Extract(top, top, change) == 1
    tight = Extract(top - 1, top - 1, change) == 0
    zero = (bits << 1) == 0
    exponent = LShR(bits & ((1 << (width - 1)) - 1), fraction)
    quarter = 1 << (width - fraction - 3)
    bias = 2 * quarter - 1
    e = BV2Int(exponent) - bias
    check(f"binary{width} chain bounds", [
        And(middle, tight) == And(ULT(3 * quarter // 2 - 1, exponent), ULT(exponent, 5 * quarter // 2)),
        And(Or(middle, zero), tight) == Or(And(middle, tight), zero),
        # Even an isolated square cannot underflow in the wider interval.
        Implies(middle, 2 * e >= 1 - bias),
        # Each bounded product is normal, with a spacing no finer
        # than the common input grid, even after rounding down.
        Implies(And(middle, tight), And(2 * e >= quarter - bias, 2 * (e + 1) <= quarter + 2)),
        Implies(middle, And(e >= quarter - bias, e + 1 <= quarter + 1)),
    ])

    # Magnitudes are integers in least subnormal units. The smallest
    # permitted input quantum is 2^(quarter-1) of these units. Model either
    # rounding neighbour of a nonzero exact sum on that grid. Any
    # representable rounding spacing is a power of two at most the
    # magnitude. Exact zero stays zero and its sign is left to the ISA.
    grid = 1 << (quarter - 1)
    cap = 1 << (quarter + 2 + bias - 1 + fraction)
    for _ in range(2):
        # Either operand can be the accumulator. Doubling the power
        # of two cap covers all signed combinations including self-add.
        cap *= 2
        if grid < 1 << fraction or cap > 1 << (2 * bias + fraction - 1):
            raise SystemExit(f"binary{width} bound outside normal range")

# Grid, cap and spacing are powers of two. A spacing finer than the
# grid represents every grid point exactly. Otherwise it is an integer
# number of grid units and divides the cap. Use quotient and remainder
# to check the two neighbours without enumerating significands.
step, limit, quotient, remainder = Ints("step limit quotient remainder")
lower = step * quotient
n = lower + remainder
cap = step * limit
domain = And(step >= 1, step <= n, n <= cap, remainder >= 0, remainder < step)
check("normal grid closed under one rounded sum", [
    Implies(domain, And(1 <= lower, lower <= n, lower <= cap)),
    Implies(And(domain, remainder > 0), And(n < lower + step, lower + step <= cap)),
])

# Each UZP2 collects high words of two binary64 operands from each
# stream. The OR and unsigned maximum are independent of the lane order.
def scaled_word(value):
    return Extract(63, 32, value) - 0x30000000


def scaled_range(value):
    exponent = Extract(62, 52, value)
    return And(ULT(767, exponent), ULT(exponent, 1280))


transitions = a ^ (a << 1)
check("scaled add dispatch", [
    (Extract(62, 61, transitions) == 2) == scaled_range(a),
    ((transitions << 1) == 0) == ((a << 1) == 0),
    (LShR((scaled_word(a) | scaled_word(b)) << 1, 30) == 0)
    == And(scaled_range(a), scaled_range(b)),
    ((a << 1) == 0) == Or(a == 0, a == 1 << 63),
])

# Positive budgets are computed before the first vector access. Bound
# every byte of every accepted batch by the preceding scalar page.
ptr, lane, offset = BitVecs("ptr lane offset", 64)
budget = (-ptr) & 4095
check("scaled add page", [
    Implies(And((ptr & 7) == 0, ULT(offset, budget)),
            LShR(ptr + offset, 12) == LShR(ptr - 8, 12)),
    Implies(And(ULT(47, budget), ULT(lane, 48)), ULT(lane, budget)),
    Implies(ULT(47, budget), ULT(budget - 48, budget)),
])
# Treat two mappings with the same offsets as aliases. An equal offset
# can affect only the corresponding byte, which is read before the store.
delta = (a - b) & 4095
safe = Or(delta == 0, Not(ULT((delta + 47) & 4095, 95)))
check("scaled add alias", [
    Implies(And(safe, ULT(lane, 48), ULT(offset, 48), lane != offset),
            ((a + lane) & 4095) != ((b + offset) & 4095)),
])
# The first scalar trip has retired. No skipped compare can terminate
# the loop, and the final ADD and CMP still execute on the ordinary path.
index, bound = Ints("index bound")
check("scaled add counter", [
    Implies(And(index >= 0, bound <= 4095 + stride, index + 6 <= bound - stride),
            And(index + 6 + stride <= bound, index + 6 < 2**64,
                *[index + j < bound for j in range(stride, 7, stride)]))
    for stride in (1, 2, 3, 6)
])

# A rotated pair of tag words tests the high bit of both physical tags
# even when ST(i) wraps back to the start of the register file.
tags = BitVec("tags", 16)
check("comparison tag selection", [
    (RotateRight(Concat(tags, tags), 2 * top) & (2 | (2 << (2 * i))) == 0)
    == And((tags & (2 << (2 * top))) == 0,
           (tags & (2 << (2 * ((top + i) % 8)))) == 0)
    for top in range(8) for i in range(8)
])


def finite(se, sig):
    exponent = se & 0x7fff
    return Or(And(exponent == 0, sig == 0),
              And(exponent != 0, exponent != 0x7fff, LShR(sig, 63) == 1))


def comparison_key(se, sig):
    negative = LShR(se, 15) == 1
    high = If(negative, If(sig == 0, 0, se ^ 0x7fff), se) ^ 0x8000
    low = If(And(negative, sig != 0), ~sig, sig)
    return Concat(high, low)


# Independently order absolute magnitudes, reversing the relation for
# negative operands. The sign of zero has no numerical effect.
sa, sb = BitVecs("sa sb", 16)
ma, mb = Concat(sa & 0x7fff, a), Concat(sb & 0x7fff, b)
na, nb = And(sa < 0, ma != 0), And(sb < 0, mb != 0)
ka, kb = comparison_key(sa, a), comparison_key(sb, b)
check("binary80 comparison", [
    Implies(And(finite(sa, a), finite(sb, b)),
            ULT(ka, kb) == If(na != nb, na, If(na, ULT(mb, ma), ULT(ma, mb)))),
    Implies(And(finite(sa, a), finite(sb, b)), (ka == kb) == And(na == nb, ma == mb)),
])

# Model LDRH zero-extension by constraining the top half of the 32-bit
# input. TST must skip exactly the status words unchanged by FNCLEX.
sw = BitVec("sw", 32)
check("clear status", [
    Implies(LShR(sw, 16) == 0, ((sw & 0xffff80ff) == 0) == ((sw & 0x7f00) == sw)),
])
# SAHF copies only the five defined bits. Overflow and control flags
# survive. The page check compares bit 12 of adjacent byte addresses.
flags, ax, address = BitVecs("flags ax address", 64)
merged = (flags & ~0xd5) | (LShR(ax, 8) & 0xd5)
check("transfer status", [
    Extract(i, i, merged) == (Extract(i + 8, i + 8, ax) if i in (0, 2, 4, 6, 7)
                              else Extract(i, i, flags)) for i in range(64)
])
check("status word crosses page", [
    (((address ^ (address + 1)) & 4096) != 0) == ((address & 4095) == 4095),
])

# STRH scales its unsigned 12-bit offset by two. Include wraparound in
# both guest addresses, even though an unmapped address will still fault.
base, disp = BitVecs("word_base word_disp", 64)
effect = base + disp
scaled = (LShR(disp, 1) & 4095) << 1
direct = And(ULT(disp, 8192), (disp & 1) == 0)
probe = And((base & 1) != 0, ((effect ^ (effect + 1)) & 4096) != 0)
check("direct word store", [
    Implies(direct, base + scaled == effect),
    Implies(direct, probe == (LShR(effect, 12) != LShR(effect + 1, 12))),
])
