"""Check a claimed factorization: do the factors multiply back to N, and is each one prime?

This is why a real factoring break is easy to prove and a rumor is not: anyone who can factor RSA-2048 can post
two numbers, and every reader can check them in a few milliseconds.
"""
from __future__ import annotations

import math
import time
from dataclasses import dataclass, field

from .challenges import CHALLENGES
from .primes import is_probable_prime


@dataclass
class Verdict:
    n: int
    factors: list[int]
    ok: bool
    problems: list[str] = field(default_factory=list)
    seconds: float = 0.0
    label: str = ""

    def lines(self) -> list[str]:
        head = self.label or f"N ({self.n.bit_length()} bits)"
        out = [f"{head}: {self.n.bit_length()} bits, {len(str(self.n))} digits"]
        for f in self.factors:
            out.append(f"  factor {f.bit_length():>5} bits  {_short(f)}")
        if self.ok:
            out.append(f"  VALID: the product equals N and every factor is prime ({self.seconds * 1000:.1f} ms)")
        else:
            out.extend(f"  INVALID: {p}" for p in self.problems)
        return out


def _short(x: int) -> str:
    s = str(x)
    return s if len(s) <= 24 else f"{s[:10]}...{s[-10:]}"


def parse_int(text: str) -> int:
    """Decimal, or hex with a 0x prefix; spaces, newlines, commas and underscores are ignored."""
    t = "".join(text.split()).replace(",", "").replace("_", "")
    return int(t, 16) if t.lower().startswith("0x") else int(t)


def resolve(target: str) -> tuple[int, str, tuple[int, ...]]:
    """An RSA challenge name (RSA-896, rsa896) or a literal number."""
    key = target.upper().replace("_", "-")
    if key.startswith("RSA") and not key.startswith("RSA-"):
        key = "RSA-" + key[3:]
    if key in CHALLENGES:
        c = CHALLENGES[key]
        return c.n, c.name, c.factors
    return parse_int(target), "", ()


def verify(n: int, factors: list[int], label: str = "") -> Verdict:
    start = time.perf_counter()
    problems = []
    if n < 2:
        problems.append("N must be at least 2")
    if not factors:
        problems.append("no factors given")
    for f in factors:
        if f < 2:
            problems.append(f"{f} is not a factor (must be at least 2)")
        elif f == n:
            problems.append("a factor equals N itself: that is not a factorization")
        elif not is_probable_prime(f):
            problems.append(f"{_short(f)} ({f.bit_length()} bits) is not prime")
    if factors and math.prod(factors) != n:
        problems.append("the factors do not multiply to N")
    return Verdict(n, list(factors), not problems, problems, time.perf_counter() - start, label)
