"""What a factoring algorithm's running-time bound says about one key size.

Bounds use L-notation: L_N[a, c] = exp(c * (ln N)^a * (ln ln N)^(1 - a)). The o(1) terms that the notation hides
are ignored, so each figure is an order-of-magnitude reading of the formula, not a measured cost. Real key-size
tables (NIST rates RSA-2048 at 112-bit security) come from calibrated records, not from the bare formula.
"""
from __future__ import annotations

import math
from dataclasses import dataclass

GNFS_C = (64 / 9) ** (1 / 3)  # 1.9229...


@dataclass(frozen=True)
class Bound:
    name: str
    status: str
    source: str
    kind: str  # "L" for L_N[a, c]; "root" for N^e; "det34" for exp(c * (ln N)^(3/4))
    a: float = 0.0
    c: float = 0.0


BOUNDS = (
    Bound("Trial division", "proven, deterministic", "textbook", "root", c=0.5),
    Bound("Harvey's exponent-1/5 method", "proven, deterministic", "Harvey, Math. Comp. 2021", "root", c=0.2),
    Bound("Lenstra-Pomerance class groups", "proven, randomized", "J. AMS 1992", "L", 0.5, 1.0),
    Bound("General number field sieve", "heuristic (used for every record)", "Buhler, Lenstra, Pomerance 1993",
          "L", 1 / 3, GNFS_C),
    Bound("Cogentic deterministic", "claimed proof, 25 Nov 2026, unreviewed",
          "google-research cogentic_research_papers/deterministic_factoring_l34", "det34", c=3.0),
    Bound("Cogentic Las Vegas", "claimed proof, 25 Nov 2026, unreviewed",
          "google-research cogentic_research_papers/integer_factorization", "L", 1 / 3, 105.0),
)


def log2_work(bits: int, b: Bound) -> float:
    """log2 of the bound's operation count for an N of the given bit length."""
    ln_n = bits * math.log(2)
    if b.kind == "root":
        return b.c * bits
    if b.kind == "det34":
        return b.c * ln_n ** 0.75 / math.log(2)
    return b.c * ln_n ** b.a * math.log(ln_n) ** (1 - b.a) / math.log(2)


def table(bits: int) -> list[tuple[Bound, float]]:
    return [(b, log2_work(bits, b)) for b in BOUNDS]


def by_name(name: str) -> Bound:
    return next(b for b in BOUNDS if b.name == name)


def crossover_bits(faster: Bound, slower: Bound, lo: float = 2.0, hi: float = 1e30) -> float:
    """Smallest bit length (to about 0.1%) from which `faster`'s bound is below `slower`'s; inf if never in range."""
    if log2_work(int(hi), faster) >= log2_work(int(hi), slower):
        return math.inf
    for _ in range(200):
        mid = math.sqrt(lo * hi)
        if log2_work(int(mid), faster) < log2_work(int(mid), slower):
            hi = mid
        else:
            lo = mid
        if hi / lo < 1.001:
            break
    return hi


def lines(bits: int) -> list[str]:
    out = [f"RSA-{bits}: log2 of the operation count each bound gives (o(1) terms ignored)"]
    rows = table(bits)
    for b, w in rows:
        out.append(f"  {b.name:<31} 2^{w:7.1f}   {b.status}")
    gnfs = log2_work(bits, by_name("General number field sieve"))
    best_b, best_w = min(((b, w) for b, w in rows if not b.status.startswith("heuristic")), key=lambda r: r[1])
    out.append(f"  Fastest bound with a proof: {best_b.name}, 2^{best_w - gnfs:.0f} times the sieve's figure.")
    x = crossover_bits(by_name("Cogentic Las Vegas"), by_name("Lenstra-Pomerance class groups"))
    out.append(f"  Cogentic's L[1/3, 105] beats the 1992 proven L[1/2, 1] only above about {x:.2e} bits.")
    return out
