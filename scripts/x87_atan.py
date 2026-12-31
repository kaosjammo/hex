"""Read and validate HEX's two ascending-power FPATAN polynomials."""
from fractions import Fraction
from pathlib import Path
import re


def coefficients(name):
    source = Path(__file__).resolve().parents[1] / "crates/hex-charm/src/v2/x87/number/transcendental.rs"
    body = source.read_text().split(f"const ATAN_{name}:")[1].split("];")[0]
    pairs = re.findall(r"Magnitude\((0x[0-9a-f_]+) << 59, (-?\d+)\)", body)
    if len(pairs) != 8 or any(int(m, 16).bit_length() != 68 for m, _ in pairs):
        raise ValueError(f"Expected eight positive 68-bit coefficients in {name}")
    terms = [int(m, 16) * Fraction(2)**(int(e) - 67) for m, e in pairs]
    if name == "Q" and terms[-1] != 1:
        raise ValueError("Expected a monic denominator")
    return terms
