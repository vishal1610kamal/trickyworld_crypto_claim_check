import os
import socket
import unittest

from claimcheck import certinfo, tlsprobe
from tests.fake_tls import (FakeServer, alert, certificate, fixture, handshake, parse_client_hello, record,
                            server_hello)


class ClientHelloShape(unittest.TestCase):
    def test_tls13_offer_matches_rfc_10024(self):
        h = parse_client_hello(tlsprobe.client_hello("example.com"))
        self.assertEqual(h["sni"], "example.com")
        self.assertEqual(h["groups"][0], 0x11EC)
        self.assertEqual(len(h["shares"][0x11EC]), 1216)  # 1184-byte ML-KEM-768 key, then 32-byte X25519
        self.assertEqual(len(h["shares"][0x001D]), 32)
        self.assertLess(h["shares"][0x11EC][-1], 0x80)  # a real X25519 key never sets the top bit
        self.assertEqual(h["versions"], [0x0304, 0x0303])
        self.assertEqual(len(h["session_id"]), 32)
        self.assertTrue({0x1301, 0x1302, 0x1303} <= set(h["suites"]))

    def test_encapsulation_key_passes_the_fips_203_modulus_check(self):
        for _ in range(20):
            ek = tlsprobe.mlkem768_encapsulation_key()
            self.assertEqual(len(ek), tlsprobe.MLKEM768_EK_LEN)
            coeffs = tlsprobe.decode12(ek[:1152])
            self.assertEqual(len(coeffs), 768)
            self.assertLess(max(coeffs), 3329)
            # ByteEncode12(ByteDecode12(ek)) == ek
            again = bytearray()
            for a, b in zip(coeffs[0::2], coeffs[1::2]):
                again += bytes((a & 0xFF, (a >> 8) | ((b & 0x0F) << 4), b >> 4))
            self.assertEqual(bytes(again), ek[:1152])

    def test_rejection_sampling_drops_values_at_or_above_q(self):
        stream = iter([bytes([0xFF] * 3 + [0x01, 0x00, 0x00] * 63)] + [os.urandom(192)] * 50)
        ek = tlsprobe.mlkem768_encapsulation_key(lambda n: next(stream)[:n] if n == 192 else os.urandom(n))
        self.assertEqual(tlsprobe.decode12(ek[:3]), [1, 0])  # 0xFFF and 0xFFF were rejected

    def test_x25519_matches_rfc_7748(self):
        # RFC 7748 section 5.2 (one iteration) and section 6.1 (Alice's and Bob's keys and their shared secret)
        k = bytes.fromhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4")
        u = bytes.fromhex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")
        self.assertEqual(tlsprobe.x25519(k, u).hex(), "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")
        alice = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        bob = bytes.fromhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
        nine = (9).to_bytes(32, "little")
        a_pub, b_pub = tlsprobe.x25519(alice, nine), tlsprobe.x25519(bob, nine)
        self.assertEqual(a_pub.hex(), "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        self.assertEqual(b_pub.hex(), "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
        shared = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
        self.assertEqual(tlsprobe.x25519(alice, b_pub).hex(), shared)
        self.assertEqual(tlsprobe.x25519(bob, a_pub).hex(), shared)

    def test_public_keys_are_on_the_curve(self):
        # u is on Curve25519 (not its twist) when u^3 + 486662 u^2 + u is a square mod p
        p = tlsprobe.X25519_P
        for _ in range(20):
            u = int.from_bytes(tlsprobe.x25519_public_key(), "little")
            rhs = (u ** 3 + 486662 * u * u + u) % p
            self.assertIn(pow(rhs, (p - 1) // 2, p), (0, 1))
            self.assertLess(u, p)

    def test_rsa_offer_is_tls12_with_rsa_suites_only(self):
        h = parse_client_hello(tlsprobe.client_hello("example.com", tls13=False))
        self.assertEqual(set(h["suites"]), set(tlsprobe.RSA_KX_SUITES))
        self.assertNotIn(43, h["extensions"])
        self.assertNotIn(51, h["extensions"])

    def test_no_sni_for_ip_literals(self):
        self.assertNotIn("sni", parse_client_hello(tlsprobe.client_hello("192.0.2.1")))


class AgainstFakeServers(unittest.TestCase):
    def run_server(self, respond):
        srv = FakeServer(respond)
        self.addCleanup(srv.close)
        return srv

    def test_hybrid_server(self):
        srv = self.run_server(lambda h: record(22, server_hello(0x1301, group=0x11EC, share_len=1120))
                              if 0x11EC in h.get("shares", {}) else alert(40))
        reply, note = tlsprobe.probe_kex("127.0.0.1", srv.port, 5)
        self.assertEqual((reply.kind, reply.version, reply.group, reply.share_len), ("server_hello", 0x0304, 0x11EC, 1120))
        self.assertEqual(note, "")

    def test_classical_server_and_hello_retry(self):
        srv = self.run_server(lambda h: record(22, server_hello(0x1302, group=0x001D, share_len=32)))
        reply, _ = tlsprobe.probe_kex("127.0.0.1", srv.port, 5)
        self.assertEqual((reply.group, tlsprobe.GROUPS[reply.group]), (0x001D, "x25519"))
        srv2 = self.run_server(lambda h: record(22, server_hello(0x1301, group=0x0017, hrr=True)))
        reply2, _ = tlsprobe.probe_kex("127.0.0.1", srv2.port, 5)
        self.assertEqual((reply2.kind, reply2.group), ("hello_retry", 0x0017))

    def test_big_hello_rejected_then_classical_accepted(self):
        def respond(h):
            if 0x11EC in h.get("shares", {}):
                return alert(47)  # what a server says if it rejects the encapsulation key
            return record(22, server_hello(0x1301, group=0x001D, share_len=32))
        srv = self.run_server(respond)
        reply, note = tlsprobe.probe_kex("127.0.0.1", srv.port, 5)
        self.assertEqual(reply.group, 0x001D)
        self.assertIn("illegal_parameter", note)
        self.assertEqual(len(srv.hellos), 2)

    def test_tls12_server_curve_from_server_key_exchange(self):
        ske = handshake(12, bytes([3]) + (0x0017).to_bytes(2, "big") + bytes([65]) + os.urandom(65) + os.urandom(72))
        flight = server_hello(0xC02F, version=None) + certificate(fixture("p256.der")) + ske + handshake(14, b"")
        srv = self.run_server(lambda h: record(22, flight))
        reply, _ = tlsprobe.probe_kex("127.0.0.1", srv.port, 5)
        self.assertEqual((reply.version, reply.cipher, reply.group), (0x0303, 0xC02F, 0x0017))

    def test_rsa_key_transport_accepted_and_certificate_read(self):
        flight = server_hello(0x009C, version=None) + certificate(fixture("rsa2048.der")) + handshake(14, b"")
        srv = self.run_server(lambda h: record(22, flight))
        reply = tlsprobe.probe_rsa_kx("127.0.0.1", srv.port, 5)
        self.assertEqual((reply.kind, reply.cipher), ("server_hello", 0x009C))
        cert = certinfo.parse(tlsprobe.first_certificate(reply.messages))
        self.assertEqual(cert.describe(), "RSA 2048 bits")

    def test_flight_split_across_records(self):
        flight = server_hello(0x009C, version=None) + certificate(fixture("rsa3072.der")) + handshake(14, b"")
        srv = self.run_server(lambda h: b"".join(record(22, flight[i:i + 100]) for i in range(0, len(flight), 100)))
        reply = tlsprobe.probe_rsa_kx("127.0.0.1", srv.port, 5)
        self.assertEqual(certinfo.parse(tlsprobe.first_certificate(reply.messages)).describe(), "RSA 3072 bits")

    def test_rsa_key_transport_refused(self):
        srv = self.run_server(lambda h: alert(40))
        reply = tlsprobe.probe_rsa_kx("127.0.0.1", srv.port, 5)
        self.assertEqual((reply.kind, reply.alert), ("alert", "handshake_failure"))

    def test_silent_close_and_closed_port(self):
        srv = self.run_server(lambda h: None)
        self.assertEqual(tlsprobe.probe_rsa_kx("127.0.0.1", srv.port, 5).kind, "closed")
        unused = socket.socket()
        unused.bind(("127.0.0.1", 0))
        port = unused.getsockname()[1]
        unused.close()  # bound, never listening: connections are refused
        self.assertEqual(tlsprobe.probe_rsa_kx("127.0.0.1", port, 2).kind, "error")


class Verdicts(unittest.TestCase):
    def test_wording(self):
        rep = tlsprobe.HostReport("example.com", group="x25519", rsa_kx=True, rsa_kx_suite="TLS_RSA_WITH_AES_128_GCM_SHA256",
                                  rsa_kx_cert=certinfo.parse(fixture("rsa2048.der")),
                                  cert=certinfo.parse(fixture("p256.der")))
        text = " ".join(tlsprobe.verdict(rep))
        self.assertIn("safe against a factoring break", text)
        self.assertIn("RSA 2048 bits certificate", text)
        self.assertIn("exposed only if elliptic-curve discrete logs fall", text)
        rep2 = tlsprobe.HostReport("example.com", group="X25519MLKEM768", hybrid=True, rsa_kx=False,
                                   cert=certinfo.parse(fixture("rsa3072.der")))
        text2 = " ".join(tlsprobe.verdict(rep2))
        self.assertIn("unless ML-KEM and X25519 both fall", text2)
        self.assertIn("impersonate", text2)
        self.assertIn("Refuses RSA key transport", text2)


class CertParsing(unittest.TestCase):
    def test_fixtures(self):
        got = {n: certinfo.parse(fixture(n + ".der")).describe() for n in ("rsa2048", "rsa3072", "p256", "p384", "ed25519")}
        self.assertEqual(got, {"rsa2048": "RSA 2048 bits", "rsa3072": "RSA 3072 bits", "p256": "EC P-256",
                               "p384": "EC P-384", "ed25519": "Ed25519"})
        self.assertEqual(certinfo.parse(fixture("p256.der")).issuer, "claimcheck test p256")

    def test_garbage(self):
        for junk in (b"", b"\x30", b"\x02\x01\x00", b"\x30\x84\xff\xff\xff\xff"):
            with self.assertRaises(certinfo.DERError):
                certinfo.parse(junk)


if __name__ == "__main__":
    unittest.main()
