import ctypes
import ctypes.util
import io
import unittest
from contextlib import redirect_stdout

from claimcheck import __main__ as cli
from claimcheck import cost, seeds


class Cost(unittest.TestCase):
    def w(self, name, bits):
        return cost.log2_work(bits, cost.by_name(name))

    def test_rsa_2048(self):
        self.assertAlmostEqual(self.w("General number field sieve", 2048), 116.9, delta=0.1)
        self.assertAlmostEqual(self.w("Cogentic Las Vegas", 2048), 6382.1, delta=0.5)
        self.assertAlmostEqual(self.w("Cogentic deterministic", 2048), 1000.9, delta=0.2)
        self.assertAlmostEqual(self.w("Lenstra-Pomerance class groups", 2048), 146.4, delta=0.1)
        self.assertEqual(self.w("Trial division", 2048), 1024)

    def test_rsa_1024(self):
        self.assertAlmostEqual(self.w("General number field sieve", 1024), 86.8, delta=0.1)

    def test_heuristic_sieve_is_fastest_at_real_sizes(self):
        for bits in (512, 1024, 2048, 4096, 15360):
            rows = cost.table(bits)
            self.assertEqual(min(rows, key=lambda r: r[1])[0].name, "General number field sieve")

    def test_crossover(self):
        x = cost.crossover_bits(cost.by_name("Cogentic Las Vegas"), cost.by_name("Lenstra-Pomerance class groups"))
        # 105 * (ln N)^(1/3) (ln ln N)^(2/3) < (ln N)^(1/2) (ln ln N)^(1/2)  <=>  ln N / ln ln N > 105^6
        ln_n = x * 0.6931471805599453
        import math
        self.assertAlmostEqual(ln_n / math.log(ln_n) / 105 ** 6, 1.0, delta=0.01)
        self.assertGreater(x, 6e13)


class Seeds(unittest.TestCase):
    def test_lrand48_matches_posix_definition(self):
        r = seeds.Rand48(0)
        self.assertEqual(r.x, 0x330E)
        r.step()
        self.assertEqual(r.x, (0x5DEECE66D * 0x330E + 0xB) % 2**48)

    def test_lrand48_matches_the_c_library(self):
        path = ctypes.util.find_library("c")
        if not path:
            self.skipTest("no C library")
        libc = ctypes.CDLL(path)
        if not hasattr(libc, "lrand48"):
            self.skipTest("no lrand48 in the C library")
        libc.lrand48.restype = ctypes.c_long
        for t in (0, 871696354, 892363570):
            libc.srand48(ctypes.c_long(t))
            ours = seeds.Rand48(t)
            self.assertTrue(all(libc.lrand48() == ours.lrand48() for _ in range(3000)), t)

    def test_every_seed_regenerates(self):
        for curve in seeds.CURVES:
            r = seeds.check(curve)
            self.assertTrue(r.seed_matches, (curve.name, r.regenerated))

    def test_p_curves_follow_from_their_seeds(self):
        for curve in seeds.CURVES:
            if curve.p:
                r = seeds.check(curve)
                self.assertTrue(r.c_matches, curve.name)
                self.assertTrue(r.curve_equation, curve.name)
                self.assertEqual(curve.c.bit_length() <= curve.p.bit_length(), True)

    def test_neighbouring_candidates_and_times_differ(self):
        p256 = next(c for c in seeds.CURVES if c.name == "P-256")
        t = seeds.unix_time(p256.when)
        self.assertNotEqual(seeds.prime_curve_seed(t, p256.candidate - 1).hex(), p256.seed)
        self.assertNotEqual(seeds.prime_curve_seed(t + 1, p256.candidate).hex(), p256.seed)

    def test_a_changed_seed_breaks_the_curve(self):
        p256 = next(c for c in seeds.CURVES if c.name == "P-256")
        wrong = bytearray(bytes.fromhex(p256.seed))
        wrong[-1] ^= 1
        self.assertNotEqual(seeds.sha1_c(bytes(wrong), p256.p), p256.c)

    def test_cli(self):
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(cli.main(["seeds"]), 0)
            self.assertEqual(cli.main(["cost", "1024", "2048"]), 0)
        self.assertEqual(out.getvalue().count("MATCH"), 9)
        self.assertIn("B-163", out.getvalue())


if __name__ == "__main__":
    unittest.main()
