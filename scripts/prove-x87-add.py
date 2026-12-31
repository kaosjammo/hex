#!/usr/bin/env python3
"""Check the local x87 addition translation lemma using Z3.

Work in magnitudes and binary64 ulps at the fixed exponent of the first
operand. The inputs to rounding are arbitrary reals. Both signs and all
four rounding modes reduce to nearest-even, floor or ceiling. The JIT
checks the register exponent and requires both stored results strictly
inside the same exponent interval. These proofs concern the arithmetic rule.
OMEN tests the emitted code, mask selection, guest state and exceptions.
"""
from z3 import RealVal, And, Bool, If, Int, Not, Or, Real, Solver, ToInt, ToReal, sat, unsat
from z3 import BitVecs, Concat, Extract, LShR, RotateRight, UGE, ULT, ZeroExt

LOW = 1 << 52
HIGH = 2 * LOW


def rounded(x, mode):
    floor = ToInt(x)
    tail = x - floor
    if mode == "nearest":
        up = Or(2 * tail > 1, And(2 * tail == 1, floor % 2 == 1))
    elif mode == "ceil":
        up = tail != 0
    else:
        up = False
    return floor + If(up, 1, 0), tail != 0, up, 2 * tail == 1


def evaluate(x, scale, mode):
    reg, inexact, inc, mid = rounded(x * scale, mode)
    store, narrowed, c1, store_mid = rounded(ToReal(reg) / scale, mode)
    return reg, store, Or(inexact, narrowed), inc, c1, Or(mid, store_mid)


def prove(precision, mode):
    scale = 1 << (precision - 53)
    x, k = Real("exact"), Int("delta")
    old = evaluate(x, scale, mode)
    new = evaluate(x + k, scale, mode)
    s = Solver()
    s.set(timeout=30000)
    # A store rounded towards smaller magnitudes may return the maximum
    # finite number even when the extended register has a larger exponent.
    # Other overflow results are outside the accepted interval already.
    last = Bool("largest_exponent")
    stored = If(And(last, old[1] >= HIGH), HIGH - 1, old[1]) if mode == "floor" else old[1]
    s.add(LOW < stored, stored < HIGH, LOW < stored + k, stored + k < HIGH)
    if mode == "floor":
        if s.check(last, x == HIGH + 2, k == -5, stored + k != new[1]) != sat:
            raise SystemExit("Missing saturation counterexample")
    s.add(old[0] >= LOW * scale, old[0] < HIGH * scale)
    # In nearest mode an odd translation is allowed only off a tie.
    # The first rounding at PC=64 always shifts by an even 2048*k.
    if mode == "nearest":
        # Negative control. Removing the tie guard must admit a wrong
        # stored value for an odd translation of a half-way input.
        if s.check(k == 1, 2*x == 2*LOW + 5, new[1] != old[1] + k) != sat:
            raise SystemExit("Missing midpoint counterexample")
        tie = old[5] if precision == 53 else old[0] % scale == scale // 2
        s.add(Or(k % 2 == 0, Not(tie)))
    if s.check() != sat:
        raise SystemExit("No witness to the assumptions")
    # An interior rounded result must come from an interior exact sum,
    # including when either argument is next to a power of two. This
    # makes the uniform spacing used by this model applicable to both.
    # Prove the two rounding steps separately. Only use a fact as a
    # lemma after its negation has been proved unsatisfiable.
    for claim in (
        stored == old[1],
        new[0] == old[0] + k * scale,
        new[1] == old[1] + k,
        And(LOW < x, x < HIGH, LOW < x + k, x + k < HIGH),
        And(LOW * scale < old[0], old[0] < HIGH * scale,
            LOW * scale < new[0], new[0] < HIGH * scale),
        new[2] == old[2], new[3] == old[3], new[4] == old[4],
    ):
        result = s.check(Not(claim))
        if result != unsat:
            print(f"{precision},{mode},{result}")
            raise SystemExit(s.reason_unknown() if str(result) == "unknown" else str(s.model()))
        s.add(claim)
    print(f"{precision},{mode},unsat")


def prove_square(precision):
    # Scale the positive rounded sum to [1,2). At exactly 1 both
    # operations are exact. Above 1 the two root midpoints are equally
    # spaced, including the midpoint immediately below 2. The square
    # has twice the spacing in [2,4). Permit either rounding at ties.
    x, product = Real("normalised"), Real("product")
    half = RealVal(1) / (1 << precision)
    error = If(x*x < 2, half, 2*half)
    s = Solver()
    s.set(timeout=30000)
    s.add(x > 1, x < 2, product >= x*x - error, product <= x*x + error)
    miss = Or(product <= (x-half)**2, product >= (x+half)**2)
    if s.check(miss) != unsat:
        raise SystemExit(f"Square-root midpoint proof failed at PC={precision}")
    # Before PE becomes sticky, preserve the 26-bit significand limit.
    # The new square then needs at most 52 bits and the root is exact.
    old, k = Int("old_significand"), Int("steps")
    s = Solver()
    unit = 1 << (precision - 26)
    new = old + k * (1 << (precision - 53))
    s.add(old % unit == 0, k % (1 << 27) == 0)
    if s.check(new % unit != 0) != unsat:
        raise SystemExit(f"Exact square grid failed at PC={precision}")
    print(f"{precision},square_root_nearest,unsat")


def prove_live(mode):
    # Work in units of the binary80 significand at the incoming exponent.
    # The operand is added once to seed the increment, then reloaded.
    base, limit = 1 << 63, 1 << 64
    reg, add = Int("reg"), Real("add")
    first, pe, c1, tie = rounded(reg + add, mode)
    delta = first - reg
    second, next_pe, next_c1, _ = rounded(first + add, mode)
    s = Solver()
    s.set(timeout=30000)
    s.add(reg >= base, reg < limit, add > 0, first < limit)
    if mode == "nearest":
        # A tie that changes the initial parity can reverse C1.
        if s.check(reg == base + 1, 2*add == 1, next_c1 != c1) != sat:
            raise SystemExit("Missing live midpoint counterexample")
        s.add(Or(delta % 2 == 0, Not(tie)))
    # Test the actual wrap guard. Carry out of bit 63 clears the J bit
    # for any admissible increment, which is strictly below 2^63.
    wrapped = (first + delta) % limit
    s.add(wrapped >= base)
    if s.check() != sat:
        raise SystemExit("Missing live addition witness")
    for claim in (And(delta >= 0, delta < base), first + delta < limit,
                  first + add < limit, second == wrapped,
                  next_pe == pe, next_c1 == c1):
        if s.check(Not(claim)) != unsat:
            raise SystemExit(f"Live addition failed for {mode}: {claim}")
        s.add(claim)
    print(f"64,live_{mode},unsat")


def prove_discarded_bits():
    # UMULH supplies only the upper half. Leave the entire lower half
    # unconstrained and require exact equality outside possible midpoints.
    product = Int("product")
    high = product / (1 << 64)
    exact, _, _, _ = rounded(ToReal(product) / (1 << 74), "nearest")
    approx = (high + 512) / 1024
    s = Solver()
    s.set(timeout=30000)
    s.add(product >= 1 << 126, product < 1 << 127)
    if s.check(approx != exact) != sat:
        raise SystemExit("Missing product midpoint counterexample")
    s.add((high + 512) % 1024 != 0)
    if s.check() != sat or s.check(approx != exact) != unsat:
        raise SystemExit("UMULH guard failed")
    print("53,product_nearest,unsat")

    # Model the 53-bit significand including the explicit leading bit.
    # A rounded carry updates the exponent in the binary64 encoding.
    sig = Int("sig")
    exact, _, _, _ = rounded(ToReal(sig) / (1 << 29), "nearest")
    approx = (sig + (1 << 28) - 1 + sig / (1 << 29) % 2) / (1 << 29)
    s = Solver()
    s.set(timeout=30000)
    s.add(sig >= 1 << 52, sig < 1 << 53)
    if s.check() != sat or s.check(approx != exact) != unsat:
        raise SystemExit("PC=24 rounding failed")
    print("24,exact_sum_nearest,unsat")


def prove_precision_change():
    # The cold path has observed an exact sum in the original binade.
    # Its encoding difference is a positive integer in units of the
    # original binary64 spacing. Consider an arbitrary later accumulator
    # in that binade. Only the addend and exponent must remain fixed.
    first, seed, x = Int("first"), Int("seed"), Int("current")
    delta = seed - first
    total = x + delta
    for pc in (24, 53):
        spacing = 1 << (53 - pc)
        # Model the entire encoding, with the hidden bit replaced by
        # the biased exponent. Only the low 30 bits affect PC=24.
        exponent = Int("biased")
        encoded = (exponent - 1) * LOW + total
        bits = encoded
        if pc == 24:
            bits = ((encoded + spacing//2 - 1 + encoded/spacing % 2) / spacing) * spacing
        decoded = bits - (exponent - 1)*LOW
        ideal = rounded(ToReal(total)/spacing, "nearest")[0] * spacing
        s = Solver()
        s.set(timeout=30000)
        s.add(998 <= exponent, exponent <= 1024, LOW <= first, first < seed,
              seed < HIGH, LOW <= x, x < HIGH)
        # Just over the boundary, an odd step can require an extra
        # rounding bit in the higher binade.
        above = rounded(ToReal(total)/(2*spacing), "nearest")[0] * (2*spacing)
        if s.check(total == HIGH + spacing, decoded != above) != sat:
            raise SystemExit("Missing precision change carry counterexample")
        s.add(bits / LOW == exponent)
        if s.check() != sat:
            raise SystemExit("No precision change witness")
        for fact in (encoded < 1 << 64, total < HIGH, decoded == ideal,
                     LOW <= decoded, decoded < HIGH):
            if s.check(Not(fact)) != unsat:
                raise SystemExit(f"Precision change failed for {pc}: {fact}")
            s.add(fact)
        print(f"{pc},loop_precision_change,unsat")


def prove_encodings():
    # These checks use the emitted register widths, including wrapping
    # exponent adjustments for multipliers below one.
    def check(label, premise, claim):
        s = Solver()
        s.set(timeout=30000)
        s.add(premise)
        if s.check() != sat or s.check(Not(claim)) != unsat:
            raise SystemExit(f"Encoding check failed for {label}")
        print(f"53,{label},unsat")

    # FLDCW reads an unsigned halfword. The emitted subtraction and
    # bit clear must admit only the two masked nearest control words.
    cw, = BitVecs("cw", 32)
    check("loop_cw", ULT(cw, 65536),
          ((cw - 0x7f) & ~0x200 == 0) == Or(cw == 0x7f, cw == 0x27f))

    x, y, sig = BitVecs("x y sig", 64)
    ex, ey = LShR(x, 52), LShR(y, 52)
    fields = 0xfff0_0000_0000_0000
    bounded = And(UGE(ex, 768), ULT(ex, 1280), UGE(ey, 768), ULT(ey, 1280))
    prepared = (y & fields) - (1024 << 52)
    encoded = (x & fields) + prepared + sig
    # The rounded significand includes its leading bit. At a rounding
    # carry the reference normalises into the next binade explicitly.
    exp = If(sig == HIGH, ex + ey - 1022, ex + ey - 1023)
    expected = (exp << 52) | (sig & (LOW - 1))
    check("product_encoding", And(bounded, UGE(sig, LOW), ULT(sig, HIGH + 1)),
          And(UGE(exp, 1), ULT(exp, 2047), encoded == expected))

    for shift, start, count in [(27, 998, 27), (32, 1000, 32)]:
        # The rotate moves every forbidden low bit above the interval.
        def delta(raw):
            return RotateRight(raw, shift) - (start << (52 - shift))

        def fits(raw):
            e = LShR(raw, 52)
            return And(UGE(e, start), ULT(e, start + count), raw & ((1 << shift) - 1) == 0)

        limit = count << (52 - shift)
        if shift == 32:
            emitted = ULT(delta(x) | delta(y), limit)
        else:
            emitted = And(ULT(delta(x), limit), ULT(delta(y), limit))
        check(f"rotate_{shift}", True, emitted == And(fits(x), fits(y)))

    def extended_exp(raw):
        return ZeroExt(5, Extract(62, 52, raw)) + 15360

    packed = Extract(31, 0, (ex | (ey << 16)) + 0x3c003c00)
    normal = And(UGE(ex, 1), ULT(ex, 2047), UGE(ey, 1), ULT(ey, 2047))
    check("alias_exponents", normal, packed == Concat(extended_exp(y), extended_exp(x)))


print("precision,magnitude_rounding,counterexample")
for precision in (53, 64):
    for mode in ("nearest", "floor", "ceil"):
        prove(precision, mode)
    prove_square(precision)
for mode in ("nearest", "floor", "ceil"):
    prove_live(mode)
prove_discarded_bits()
prove_encodings()
prove_precision_change()
