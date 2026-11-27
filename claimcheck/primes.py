"""Primality testing for claimed factors: Baillie-PSW plus extra random Miller-Rabin rounds.

A factoring claim is only checked once each factor is shown to be prime, otherwise "N = 1 x N" would pass.
Baillie-PSW (a strong base-2 test and a strong Lucas test) has no known counterexample; the random
rounds guard against composites built to fool fixed bases.
"""
from __future__ import annotations

import math
import secrets

SMALL_PRIMES = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97)


def _strong_probable_prime(n: int, base: int) -> bool:
    """Miller-Rabin round: n - 1 = d * 2^s with d odd."""
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    x = pow(base, d, n)
    if x in (1, n - 1):
        return True
    for _ in range(s - 1):
        x = x * x % n
        if x == n - 1:
            return True
    return False


def _jacobi(a: int, n: int) -> int:
    """Jacobi symbol (a/n) for odd n > 0."""
    a %= n
    result = 1
    while a:
        while a % 2 == 0:
            a //= 2
            if n % 8 in (3, 5):
                result = -result
        a, n = n, a
        if a % 4 == 3 and n % 4 == 3:
            result = -result
        a %= n
    return result if n == 1 else 0


def _strong_lucas_probable_prime(n: int) -> bool:
    """Strong Lucas test with Selfridge's parameters (D = 5, -7, 9, -11, ...; P = 1; Q = (1 - D) / 4)."""
    if math.isqrt(n) ** 2 == n:  # no D with (D/n) = -1 exists for squares
        return False
    d = 5
    while True:
        j = _jacobi(d, n)
        if j == -1:
            break
        if j == 0 and abs(d) != n:
            return False
        d = -d - 2 if d > 0 else -d + 2
    p, q = 1, (1 - d) // 4
    # n + 1 = k * 2^s with k odd
    k, s = n + 1, 0
    while k % 2 == 0:
        k //= 2
        s += 1

    def half(x: int) -> int:  # x / 2 mod n (n is odd)
        x %= n
        return (x + n) // 2 if x % 2 else x // 2

    # U_k, V_k by binary expansion of k (left to right)
    u, v, qk = 1, p, q % n  # U_1, V_1, Q^1
    for bit in bin(k)[3:]:
        u, v = u * v % n, (v * v - 2 * qk) % n
        qk = qk * qk % n
        if bit == "1":
            u, v = half(p * u + v), half(d * u + p * v)
            qk = qk * q % n
    if u == 0 or v == 0:
        return True
    for _ in range(s - 1):
        v = (v * v - 2 * qk) % n
        qk = qk * qk % n
        if v == 0:
            return True
    return False


def is_probable_prime(n: int, extra_rounds: int = 16) -> bool:
    if n < 2:
        return False
    for p in SMALL_PRIMES:
        if n % p == 0:
            return n == p
    if not _strong_probable_prime(n, 2) or not _strong_lucas_probable_prime(n):
        return False
    for _ in range(extra_rounds):
        if not _strong_probable_prime(n, 2 + secrets.randbelow(n - 3)):
            return False
    return True
