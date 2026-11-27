"""Regenerate the NIST curve seeds from 1990s clock readings, then the P-curves from their seeds.

For 25 years nobody could say where the NSA-supplied seeds in FIPS 186 came from. On 16 October 2026 Anthropic
reported that Claude had found them: the output of the C library's lrand48 generator, seeded with Unix
timestamps from May 1997 to April 1998 (https://www.anthropic.com/research/ecdsa-curve-origins). This module
does not trust that report. It
  1. implements lrand48 from its POSIX definition and regenerates each seed from the reported timestamp and
     candidate number, and compares it with the seed printed in FIPS 186-4, Appendix D.1.2;
  2. runs the SHA-1 procedure that FIPS 186-4 says turns each P-curve seed into c, and checks the published
     b against b^2 * c = -27 (mod p).
Step 2 links the seed to the curve; step 1 links the clock to the seed.
"""
from __future__ import annotations

import calendar
import hashlib
import time
from dataclasses import dataclass

# POSIX drand48 family: X(n+1) = (a * X(n) + c) mod 2^48
A48, C48, M48 = 0x5DEECE66D, 0xB, 1 << 48


class Rand48:
    """srand48()/lrand48() as POSIX defines them."""

    def __init__(self, seedval: int):
        # srand48 sets the high 32 bits of X to the low 32 bits of seedval and the low 16 bits to 0x330E
        self.x = ((seedval & 0xFFFFFFFF) << 16) | 0x330E

    def step(self) -> int:
        self.x = (A48 * self.x + C48) % M48
        return self.x

    def lrand48(self) -> int:
        return self.step() >> 17  # the top 31 bits


def unix_time(utc: str) -> int:
    return calendar.timegm(time.strptime(utc, "%Y-%m-%d %H:%M:%S"))


def prime_curve_seed(timestamp: int, candidate: int) -> bytes:
    """20 bytes per candidate, one byte per call: lrand48() >> 23 (the top 8 bits of the state)."""
    r = Rand48(timestamp)
    out = bytearray()
    for i in range(20 * candidate):
        b = r.lrand48() >> 23
        if i >= 20 * (candidate - 1):
            out.append(b)
    return bytes(out)


def binary_curve_seed(timestamp: int, candidate: int) -> bytes:
    """Seeded with the timestamp halved; five 32-bit words per candidate, each a full lrand48() output."""
    r = Rand48(timestamp // 2)
    out = bytearray()
    for i in range(5 * candidate):
        w = r.lrand48()
        if i >= 5 * (candidate - 1):
            out += w.to_bytes(4, "big")
    return bytes(out)


@dataclass(frozen=True)
class Curve:
    name: str
    seed: str  # as printed in FIPS 186-4 Appendix D.1.2
    when: str  # UTC, as reported by Anthropic
    candidate: int
    p: int = 0  # prime curves only
    c: int = 0
    b: int = 0


P = Curve
CURVES = (
    P("P-192", "3045ae6fc8422f64ed579528d38120eae12196d5", "1997-05-18 14:45:34", 139,
      6277101735386680763835789423207666416083908700390324961279,
      0x3099d2bbbfcb2538542dcd5fb078b6ef5f3d6fe2c745de65,
      0x64210519e59c80e70fa7e9ab72243049feb8deecc146b9b1),
    P("P-224", "bd71344799d5c7fcdc45b59fa3b9ab8f6a948bc5", "1998-04-03 12:52:07", 7026,
      26959946667150639794667015087019630673557916260026308143510066298881,
      0x5b056c7e11dd68f40469ee7f3c7a7d74f7d121116506d031218291fb,
      0xb4050a850c04b3abf54132565044b0b7d7bfd8ba270b39432355ffb4),
    P("P-256", "c49d360886e704936a6678e1139d26b7819f7e90", "1997-08-16 01:52:34", 1842,
      115792089210356248762697446949407573530086143415290314195533631308867097853951,
      0x7efba1662985be9403cb055c75d4f7e0ce8d84a9c5114abcaf3177680104fa0d,
      0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b),
    P("P-384", "a335926aa319a27a1d00896a6773a4827acdac73", "1997-08-30 14:50:08", 2688,
      int("394020061963944792122790401001436138050797392704654466679482934042457217714968703290472660882589380018"
          "61606973112319"),
      int("79d1e655f868f02fff48dcdee14151ddb80643c1406d0ca10dfe6fc52009540a495e8042ea5f744f6e184667cc722483", 16),
      int("b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef", 16)),
    P("P-521", "d09e8800291cb85396cc6717393284aaa0da64ba", "1997-08-08 01:12:04", 1136,
      int("686479766013060971498190079908139321726943530014330540939446345918554318339765605212255964066145455497"
          "7296311391480858037121987999716643812574028291115057151"),
      int("0b48bfa5f420a34949539d2bdfc264eeeeb077688e44fbf0ad8f6d0edb37bd6b533281000518e19f1b9ffbe0fe9ed8a3c2200b8f"
          "875e523868c70c1e5bf55bad637", 16),
      int("051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573d"
          "f883d2c34f1ef451fd46b503f00", 16)),
    Curve("B-233", "74d59ff07f6b413d0ea14b344b20a2db049b50c3", "1998-04-17 15:24:18", 155),
    Curve("B-283", "77e2b07370eb0f832a6dd5b62dfc88cd06bb84be", "1998-04-17 15:27:44", 32),
    Curve("B-409", "4099b5a457f9d69f79213d094c4bcd4d4262210b", "1998-04-17 15:30:18", 60),
    Curve("B-571", "2aa058f73a0e33ab486b0f610410c53a7f132310", "1998-04-17 15:32:08", 73),
)
UNEXPLAINED = {"B-163": "85e25bfe5c86226cdb12016f7553f9d0e693a268"}  # fits nothing Anthropic tried


def regenerate(curve: Curve) -> bytes:
    t = unix_time(curve.when)
    if curve.p:
        return prime_curve_seed(t, curve.candidate)
    return binary_curve_seed(t, curve.candidate)


def sha1_c(seed: bytes, p: int) -> int:
    """The SHA-1 based method FIPS 186-4 cites (ANSI X9.62) for turning a seed into c, for a prime p."""
    t = p.bit_length()
    s = (t - 1) // 160
    h = t - 160 * s
    g = 8 * len(seed)
    w0 = int.from_bytes(hashlib.sha1(seed).digest(), "big") & ((1 << h) - 1)  # rightmost h bits
    w0 &= ~(1 << (h - 1))  # leftmost of those bits set to 0
    z = int.from_bytes(seed, "big")
    c = w0
    for i in range(1, s + 1):
        si = ((z + i) % (1 << g)).to_bytes(g // 8, "big")
        c = (c << 160) | int.from_bytes(hashlib.sha1(si).digest(), "big")
    return c


@dataclass
class SeedResult:
    curve: Curve
    regenerated: str
    seed_matches: bool
    c_matches: bool | None = None
    curve_equation: bool | None = None


def check(curve: Curve) -> SeedResult:
    seed = regenerate(curve)
    r = SeedResult(curve, seed.hex(), seed.hex() == curve.seed)
    if curve.p:
        published = bytes.fromhex(curve.seed)
        r.c_matches = sha1_c(published, curve.p) == curve.c
        r.curve_equation = (curve.b * curve.b * curve.c + 27) % curve.p == 0
    return r


def lines() -> list[str]:
    out = ["Seeds regenerated from srand48(<UTC time>) and lrand48(), compared with FIPS 186-4 Appendix D.1.2:"]
    for curve in CURVES:
        r = check(curve)
        mark = "MATCH" if r.seed_matches else "DIFFERENT"
        extra = ""
        if curve.p:
            extra = "; SHA-1(seed) gives the published c: %s; b^2*c = -27 mod p: %s" % (
                "yes" if r.c_matches else "NO", "yes" if r.curve_equation else "NO")
        out.append(f"  {curve.name:<6} {curve.when} #{curve.candidate:<5} {r.regenerated}  {mark}{extra}")
    for name, seed in UNEXPLAINED.items():
        out.append(f"  {name:<6} {seed}  still unexplained (no timestamp reported)")
    return out
