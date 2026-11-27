import io
import math
import unittest
from contextlib import redirect_stdout

from claimcheck import __main__ as cli
from claimcheck import factors, primes
from claimcheck.challenges import CHALLENGES

# Printed in the finders' own posts (cognition.com/blog/factoring-rsa-260, saweis.net/posts/rsa-896.html)
RSA260_P = int("4397328654844826923795068102505872571721883526553349659561256924505973939597593482272505698004801207988043"
               "088656411102133523080581")
RSA896_Q = int("6472181611021954480587686981776239513806169362669869892430119335728628709058309043618515424501548524314161"
               "36790787107595965374752513489")


class Primes(unittest.TestCase):
    def test_small_numbers(self):
        expected = [n for n in range(2, 2000) if all(n % d for d in range(2, math.isqrt(n) + 1))]
        self.assertEqual([n for n in range(2000) if primes.is_probable_prime(n)], expected)

    def test_carmichael_and_strong_pseudoprimes_are_rejected(self):
        # Carmichael numbers, and 3215031751, a strong pseudoprime to bases 2, 3, 5 and 7
        for n in (561, 1105, 1729, 2465, 2821, 6601, 8911, 3215031751, 2152302898747, 3474749660383):
            self.assertFalse(primes.is_probable_prime(n), n)

    def test_each_half_of_baillie_psw_catches_what_the_other_misses(self):
        # 2047 = 23 * 89 fools base-2 Miller-Rabin; 5459 = 53 * 103 and 5777 = 53 * 109 fool the strong Lucas test
        self.assertTrue(primes._strong_probable_prime(2047, 2))
        self.assertFalse(primes._strong_lucas_probable_prime(2047))
        for n in (5459, 5777, 10877):
            self.assertTrue(primes._strong_lucas_probable_prime(n), n)
            self.assertFalse(primes._strong_probable_prime(n, 2), n)
        for p in (101, 7919, 2**61 - 1):
            self.assertTrue(primes._strong_lucas_probable_prime(p), p)

    def test_known_large_primes(self):
        for n in (2**127 - 1, 2**521 - 1, 2**607 - 1):
            self.assertTrue(primes.is_probable_prime(n))
        self.assertFalse(primes.is_probable_prime((2**127 - 1) * (2**61 - 1)))
        self.assertFalse(primes.is_probable_prime((2**89 - 1) ** 2))


class Challenges(unittest.TestCase):
    def test_sizes(self):
        sizes = {name: c.n.bit_length() for name, c in CHALLENGES.items()}
        self.assertEqual(sizes, {"RSA-250": 829, "RSA-260": 862, "RSA-896": 896, "RSA-1024": 1024, "RSA-2048": 2048})
        self.assertEqual(len(str(CHALLENGES["RSA-2048"].n)), 617)

    def test_values_match_the_finders_posts(self):
        self.assertIn(RSA260_P, CHALLENGES["RSA-260"].factors)
        self.assertIn(RSA896_Q, CHALLENGES["RSA-896"].factors)

    def test_published_factorizations_verify(self):
        for name in ("RSA-250", "RSA-260", "RSA-896"):
            c = CHALLENGES[name]
            v = factors.verify(c.n, list(c.factors), name)
            self.assertTrue(v.ok, (name, v.problems))
            self.assertEqual(math.prod(c.factors), c.n)

    def test_unsolved_have_no_factors(self):
        self.assertEqual(CHALLENGES["RSA-2048"].factors, ())
        self.assertEqual(CHALLENGES["RSA-1024"].factors, ())


class Verify(unittest.TestCase):
    def test_wrong_claims(self):
        n = CHALLENGES["RSA-260"].n
        self.assertFalse(factors.verify(n, [2, 3]).ok)
        self.assertIn("a factor equals N itself", " ".join(factors.verify(n, [1, n]).problems + factors.verify(n, [n]).problems))
        p, q = CHALLENGES["RSA-260"].factors
        v = factors.verify(n * 9, [p, q, 9])
        self.assertFalse(v.ok)
        self.assertTrue(any("not prime" in x for x in v.problems))
        self.assertTrue(factors.verify(n * 9, [p, q, 3, 3]).ok)

    def test_parse_and_resolve(self):
        self.assertEqual(factors.parse_int("0xff"), 255)
        self.assertEqual(factors.parse_int("1 000_000,000"), 1000000000)
        self.assertEqual(factors.resolve("rsa896")[1], "RSA-896")
        self.assertEqual(factors.resolve("rsa_2048")[1], "RSA-2048")
        self.assertEqual(factors.resolve("15"), (15, "", ()))

    def test_cli_exit_codes(self):
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(cli.main(["factors", "RSA-896"]), 0)
            self.assertEqual(cli.main(["factors", "RSA-2048"]), 2)
            self.assertEqual(cli.main(["factors", "RSA-260", "2", "3"]), 1)
            self.assertEqual(cli.main(["factors", "15", "3", "5"]), 0)
        self.assertIn("VALID", out.getvalue())
        self.assertIn("none have been published", out.getvalue())


if __name__ == "__main__":
    unittest.main()
