"""Live probes of two public sites. Off unless CLAIMCHECK_LIVE=1, because they leave this machine."""
import os
import unittest

from claimcheck import tlsprobe

LIVE = os.environ.get("CLAIMCHECK_LIVE") == "1"


@unittest.skipUnless(LIVE, "set CLAIMCHECK_LIVE=1 to probe public sites")
class Live(unittest.TestCase):
    def test_cloudflare_negotiates_the_hybrid_group(self):
        rep = tlsprobe.check("www.cloudflare.com", timeout=15)
        self.assertEqual(rep.tls_version, "TLS 1.3", rep.errors)
        self.assertEqual(rep.group, "X25519MLKEM768")
        self.assertTrue(rep.hybrid)
        self.assertIsNotNone(rep.cert)

    def test_a_second_site_answers_both_probes(self):
        rep = tlsprobe.check("www.google.com", timeout=15)
        self.assertTrue(rep.group, rep.errors)
        self.assertIn(rep.rsa_kx, (True, False))


if __name__ == "__main__":
    unittest.main()
