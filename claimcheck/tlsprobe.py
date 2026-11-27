"""What a server's TLS would lose if factoring, or elliptic-curve discrete logs, fell.

Three read-only probes per host, each a single handshake that stops at the server's first reply:
  kex     a browser-like TLS 1.3 offer of the hybrid group X25519MLKEM768 (RFC 10024) plus X25519 and P-256;
          the server's ServerHello names the group it picked. TLS 1.2 servers are followed to their
          ServerKeyExchange to read the curve.
  rsa     a TLS 1.2 offer of RSA key transport suites only (TLS_RSA_WITH_*). A server that accepts lets the
          key of every such session be recovered later by whoever can factor its certificate key.
  cert    an ordinary handshake through Python's ssl module, to read the certificate's key and issuer.
No application data is sent. Python's ssl module can't offer ML-KEM on OpenSSL older than 3.5, so the first two
probes build their ClientHello by hand.
"""
from __future__ import annotations

import secrets
import socket
import ssl
import struct
import time
from dataclasses import dataclass, field

from . import certinfo

GROUPS = {
    0x11EC: "X25519MLKEM768", 0x11EB: "SecP256r1MLKEM768", 0x11ED: "SecP384r1MLKEM1024",
    0x6399: "X25519Kyber768Draft00", 0x001D: "x25519", 0x001E: "x448", 0x0017: "secp256r1",
    0x0018: "secp384r1", 0x0019: "secp521r1", 0x0100: "ffdhe2048", 0x0101: "ffdhe3072",
}
HYBRID = {0x11EC, 0x11EB, 0x11ED, 0x6399}
X25519MLKEM768, X25519, SECP256R1, SECP384R1 = 0x11EC, 0x001D, 0x0017, 0x0018

TLS13_SUITES = (0x1301, 0x1302, 0x1303)
ECDHE_SUITES = (0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0xC009, 0xC013, 0xC00A, 0xC014)
RSA_KX_SUITES = {
    0x009C: "TLS_RSA_WITH_AES_128_GCM_SHA256", 0x009D: "TLS_RSA_WITH_AES_256_GCM_SHA384",
    0x003C: "TLS_RSA_WITH_AES_128_CBC_SHA256", 0x003D: "TLS_RSA_WITH_AES_256_CBC_SHA256",
    0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA", 0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
    0x000A: "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
}
SIG_ALGS = (0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0807, 0x0201, 0x0203)
HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
ALERTS = {
    10: "unexpected_message", 40: "handshake_failure", 47: "illegal_parameter", 50: "decode_error",
    70: "protocol_version", 71: "insufficient_security", 80: "internal_error", 109: "missing_extension",
    112: "unrecognized_name", 120: "no_application_protocol",
}

MLKEM_Q, MLKEM768_EK_LEN = 3329, 1184
X25519_P = 2**255 - 19


def x25519(scalar: bytes, u: bytes) -> bytes:
    """X25519 as RFC 7748 section 5 defines it: clamp the scalar, run the Montgomery ladder on the u-coordinate."""
    k = bytearray(scalar)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    n, p = int.from_bytes(k, "little"), X25519_P
    x1 = int.from_bytes(u, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for bit in range(254, -1, -1):
        kt = (n >> bit) & 1
        swap ^= kt
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = kt
        a, b = (x2 + z2) % p, (x2 - z2) % p
        aa, bb = a * a % p, b * b % p
        e = (aa - bb) % p
        c, d = (x3 + z3) % p, (x3 - z3) % p
        da, cb = d * a % p, c * b % p
        x3, z3 = (da + cb) ** 2 % p, x1 * (da - cb) ** 2 % p
        x2, z2 = aa * bb % p, e * (aa + 121665 * e) % p
    if swap:
        x2, x3, z2, z3 = x3, x2, z3, z2
    return (x2 * pow(z2, p - 2, p) % p).to_bytes(32, "little")


def x25519_public_key(rand=secrets.token_bytes) -> bytes:
    """A real public key: a random scalar times the base point. Random bytes would not do: about half of all
    u-coordinates lie on the curve's twist, and one live server rejected most hellos carrying random bytes with
    illegal_parameter while accepting every hello with real keys."""
    return x25519(rand(32), (9).to_bytes(32, "little"))


def _u8(b: bytes) -> bytes:
    return struct.pack("!B", len(b)) + b


def _u16(b: bytes) -> bytes:
    return struct.pack("!H", len(b)) + b


def _ext(kind: int, body: bytes) -> bytes:
    return struct.pack("!H", kind) + _u16(body)


def mlkem768_encapsulation_key(rand=secrets.token_bytes) -> bytes:
    """1184 bytes in ML-KEM-768's encapsulation-key format (FIPS 203): 768 coefficients below q, packed
    12 bits each, then a 32-byte seed. Servers must run FIPS 203's modulus check on it (RFC 10024 section 4.2),
    so every coefficient is kept below 3329. Nobody holds a decapsulation key for it: the probe never
    finishes a handshake."""
    coeffs = []
    while len(coeffs) < 768:
        block = rand(192)
        for i in range(0, 192, 3):  # rejection sampling, as ML-KEM's own SampleNTT does
            d1 = block[i] | ((block[i + 1] & 0x0F) << 8)
            d2 = (block[i + 1] >> 4) | (block[i + 2] << 4)
            for d in (d1, d2):
                if d < MLKEM_Q and len(coeffs) < 768:
                    coeffs.append(d)
    out = bytearray()
    for a, b in zip(coeffs[0::2], coeffs[1::2]):  # ByteEncode_12
        out += bytes((a & 0xFF, (a >> 8) | ((b & 0x0F) << 4), b >> 4))
    return bytes(out) + rand(32)


def decode12(data: bytes) -> list[int]:
    """ByteDecode_12, for tests."""
    vals = []
    for i in range(0, len(data) - len(data) % 3, 3):
        x, y, z = data[i], data[i + 1], data[i + 2]
        vals += [x | ((y & 0x0F) << 8), (y >> 4) | (z << 4)]
    return vals


def client_hello(host: str, *, tls13: bool = True, suites=None, groups=None, shares=None,
                 rand=secrets.token_bytes) -> bytes:
    """A complete ClientHello record."""
    if tls13:
        suites = suites or TLS13_SUITES + ECDHE_SUITES
        groups = groups or (X25519MLKEM768, X25519, SECP256R1, SECP384R1)
        if shares is None:
            shares = ((X25519MLKEM768, mlkem768_encapsulation_key(rand) + x25519_public_key(rand)),
                      (X25519, x25519_public_key(rand)))
    else:
        suites = suites or tuple(RSA_KX_SUITES)
    exts = b""
    if host and not _is_ip(host):
        name = host.encode("idna")
        exts += _ext(0, _u16(b"\x00" + _u16(name)))
    exts += _ext(23, b"")  # extended_master_secret
    exts += _ext(0xFF01, b"\x00")  # renegotiation_info
    exts += _ext(13, _u16(b"".join(struct.pack("!H", s) for s in SIG_ALGS)))
    if tls13:
        exts += _ext(10, _u16(b"".join(struct.pack("!H", g) for g in groups)))
        exts += _ext(11, _u8(b"\x00"))  # ec_point_formats: uncompressed (TLS 1.2 fallback)
        exts += _ext(43, _u8(struct.pack("!HH", 0x0304, 0x0303)))
        exts += _ext(45, _u8(b"\x01"))  # psk_dhe_ke
        exts += _ext(51, _u16(b"".join(struct.pack("!H", g) + _u16(k) for g, k in shares)))
    body = (struct.pack("!H", 0x0303) + rand(32) + _u8(rand(32))
            + _u16(b"".join(struct.pack("!H", s) for s in suites)) + _u8(b"\x00") + _u16(exts))
    hs = struct.pack("!B", 1) + len(body).to_bytes(3, "big") + body
    return struct.pack("!BHH", 22, 0x0301, len(hs)) + hs


def _is_ip(host: str) -> bool:
    for fam in (socket.AF_INET, socket.AF_INET6):
        try:
            socket.inet_pton(fam, host)
            return True
        except OSError:
            pass
    return False


@dataclass
class Reply:
    kind: str  # server_hello, hello_retry, alert, closed, error
    version: int = 0
    cipher: int = 0
    group: int = 0
    share_len: int = 0
    alert: str = ""
    error: str = ""
    messages: list[tuple[int, bytes]] = field(default_factory=list)


class _Reader:
    def __init__(self, sock: socket.socket, deadline: float):
        self.sock, self.deadline, self.buf, self.hs = sock, deadline, b"", b""

    def _need(self, n: int) -> bool:
        while len(self.buf) < n:
            left = self.deadline - time.monotonic()
            if left <= 0:
                raise socket.timeout("timed out")
            self.sock.settimeout(left)
            chunk = self.sock.recv(65536)
            if not chunk:
                return False
            self.buf += chunk
        return True

    def record(self) -> tuple[int, bytes] | None:
        if not self._need(5):
            return None
        rtype, _, length = struct.unpack("!BHH", self.buf[:5])
        if length > 18432 or not self._need(5 + length):
            return None
        payload, self.buf = self.buf[5:5 + length], self.buf[5 + length:]
        return rtype, payload

    def message(self) -> tuple[int, bytes] | Reply | None:
        """Next handshake message, or a Reply for an alert or a closed connection."""
        while True:
            if len(self.hs) >= 4:
                n = int.from_bytes(self.hs[1:4], "big")
                if len(self.hs) >= 4 + n:
                    msg, self.hs = (self.hs[0], self.hs[4:4 + n]), self.hs[4 + n:]
                    return msg
            rec = self.record()
            if rec is None:
                return Reply("closed")
            rtype, payload = rec
            if rtype == 21 and len(payload) >= 2:
                return Reply("alert", alert=ALERTS.get(payload[1], f"alert {payload[1]}"))
            if rtype == 22:
                self.hs += payload
            elif rtype == 20:
                continue
            else:
                return Reply("error", error=f"unexpected record type {rtype}")


def parse_server_hello(body: bytes) -> Reply:
    i = 0
    legacy = struct.unpack("!H", body[i:i + 2])[0]
    rnd = body[2:34]
    i = 34
    i += 1 + body[i]
    cipher = struct.unpack("!H", body[i:i + 2])[0]
    i += 3
    reply = Reply("hello_retry" if rnd == HRR_RANDOM else "server_hello", version=legacy, cipher=cipher)
    if i + 2 <= len(body):
        end = i + 2 + struct.unpack("!H", body[i:i + 2])[0]
        i += 2
        while i + 4 <= end:
            kind, n = struct.unpack("!HH", body[i:i + 4])
            data = body[i + 4:i + 4 + n]
            if kind == 43 and n == 2:
                reply.version = struct.unpack("!H", data)[0]
            elif kind == 51 and n >= 2:
                reply.group = struct.unpack("!H", data[:2])[0]
                if n >= 4:
                    reply.share_len = struct.unpack("!H", data[2:4])[0]
            i += 4 + n
    return reply


def exchange(host: str, port: int, hello: bytes, timeout: float = 8.0, follow_tls12: bool = False) -> Reply:
    deadline = time.monotonic() + timeout
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.sendall(hello)
            reader = _Reader(sock, deadline)
            first = reader.message()
            if isinstance(first, Reply):
                return first
            mtype, body = first
            if mtype != 2:
                return Reply("error", error=f"expected ServerHello, got handshake type {mtype}")
            reply = parse_server_hello(body)
            if follow_tls12 and reply.kind == "server_hello" and reply.version == 0x0303:
                # TLS 1.2: the curve is in ServerKeyExchange (type 12), after the Certificate
                for _ in range(6):
                    nxt = reader.message()
                    if isinstance(nxt, Reply) or nxt is None:
                        break
                    reply.messages.append(nxt)
                    if nxt[0] == 12 and len(nxt[1]) >= 3 and nxt[1][0] == 3:
                        reply.group = struct.unpack("!H", nxt[1][1:3])[0]
                        break
                    if nxt[0] == 14:
                        break
            return reply
    except (OSError, socket.timeout) as exc:
        return Reply("error", error=str(exc) or exc.__class__.__name__)


@dataclass
class HostReport:
    host: str
    port: int = 443
    tls_version: str = ""
    group: str = ""
    hybrid: bool = False
    kex_note: str = ""
    rsa_kx: bool | None = None
    rsa_kx_suite: str = ""
    rsa_kx_cert: certinfo.CertKey | None = None
    cert: certinfo.CertKey | None = None
    cert_verified: bool | None = None
    errors: list[str] = field(default_factory=list)

    def row(self) -> dict:
        return {
            "host": self.host, "port": self.port, "tls": self.tls_version, "group": self.group,
            "hybrid_pq": self.hybrid, "kex_note": self.kex_note, "rsa_key_exchange": self.rsa_kx, "rsa_suite": self.rsa_kx_suite,
            "rsa_suite_cert": self.rsa_kx_cert.describe() if self.rsa_kx_cert else "",
            "cert_key": self.cert.describe() if self.cert else "", "cert_signed_with": self.cert.signed_with if self.cert else "",
            "issuer": self.cert.issuer if self.cert else "", "cert_verified": self.cert_verified,
            "errors": "; ".join(self.errors),
        }


def _version_name(v: int) -> str:
    return {0x0304: "TLS 1.3", 0x0303: "TLS 1.2", 0x0302: "TLS 1.1", 0x0301: "TLS 1.0"}.get(v, hex(v))


def probe_kex(host: str, port: int = 443, timeout: float = 8.0) -> tuple[Reply, str]:
    reply = exchange(host, port, client_hello(host), timeout, follow_tls12=True)
    note = ""
    if reply.kind in ("error", "closed", "alert"):
        # A 1.4 KB hello trips some middleboxes: retry without the post-quantum share to tell the two apart
        classic = client_hello(host, groups=(X25519, SECP256R1, SECP384R1), shares=((X25519, x25519_public_key()),))
        retry = exchange(host, port, classic, timeout, follow_tls12=True)
        if retry.kind in ("server_hello", "hello_retry"):
            note = f"only answered without the post-quantum share ({reply.alert or reply.error or reply.kind})"
            reply = retry
    return reply, note


def probe_rsa_kx(host: str, port: int = 443, timeout: float = 8.0) -> Reply:
    return exchange(host, port, client_hello(host, tls13=False), timeout, follow_tls12=True)


def first_certificate(messages: list[tuple[int, bytes]]) -> bytes | None:
    """The leaf certificate from a TLS 1.2 Certificate message (sent in the clear before TLS 1.3)."""
    for mtype, body in messages:
        if mtype == 11 and len(body) >= 6:
            n = int.from_bytes(body[3:6], "big")
            return body[6:6 + n] if 6 + n <= len(body) else None
    return None


def probe_cert(host: str, port: int = 443, timeout: float = 8.0) -> tuple[bytes | None, bool | None, str]:
    for verify in (True, False):
        ctx = ssl.create_default_context()
        if not verify:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=None if _is_ip(host) else host) as tls:
                    return tls.getpeercert(binary_form=True), verify, ""
        except ssl.SSLCertVerificationError:
            continue
        except (OSError, ssl.SSLError) as exc:
            return None, None, str(exc)
    return None, None, "no certificate"


def check(host: str, port: int = 443, timeout: float = 8.0) -> HostReport:
    rep = HostReport(host, port)
    reply, note = probe_kex(host, port, timeout)
    rep.kex_note = note
    if reply.kind == "server_hello":
        rep.tls_version = _version_name(reply.version)
        rep.group = GROUPS.get(reply.group, hex(reply.group) if reply.group else "unknown")
        rep.hybrid = reply.group in HYBRID
        if reply.version == 0x0304 and reply.group == X25519MLKEM768 and reply.share_len != 1120:
            rep.errors.append(f"hybrid share was {reply.share_len} bytes, expected 1120")
    elif reply.kind == "hello_retry":
        rep.tls_version = "TLS 1.3"
        rep.group = GROUPS.get(reply.group, hex(reply.group))
        rep.hybrid = reply.group in HYBRID
        rep.kex_note = (rep.kex_note + "; " if rep.kex_note else "") + "asked for a different key share (HelloRetryRequest)"
    else:
        rep.errors.append(f"key exchange probe: {reply.alert or reply.error or reply.kind}")
    rsa = probe_rsa_kx(host, port, timeout)
    if rsa.kind == "server_hello":
        rep.rsa_kx = rsa.cipher in RSA_KX_SUITES
        rep.rsa_kx_suite = RSA_KX_SUITES.get(rsa.cipher, hex(rsa.cipher))
        der = first_certificate(rsa.messages)
        if der:
            try:
                rep.rsa_kx_cert = certinfo.parse(der)
            except certinfo.DERError:
                pass
    elif rsa.kind in ("alert", "closed"):
        rep.rsa_kx = False
    else:
        rep.errors.append(f"RSA key exchange probe: {rsa.error or rsa.kind}")
    der, verified, err = probe_cert(host, port, timeout)
    if der:
        try:
            rep.cert = certinfo.parse(der)
        except certinfo.DERError as exc:
            rep.errors.append(f"certificate: {exc}")
        rep.cert_verified = verified
    elif err:
        rep.errors.append(f"certificate: {err}")
    return rep


def verdict(rep: HostReport) -> list[str]:
    """Plain-language reading of a report under the three scenarios people are asking about."""
    out = []
    if rep.group:
        if rep.hybrid:
            out.append(f"Key exchange {rep.group}: recorded sessions stay sealed unless ML-KEM and X25519 both fall.")
        else:
            out.append(f"Key exchange {rep.group} only: safe against a factoring break; recorded sessions open "
                       "if elliptic-curve discrete logs fall (to a quantum computer or a new algorithm).")
    if rep.rsa_kx:
        key = f" with an {rep.rsa_kx_cert.describe()} certificate" if rep.rsa_kx_cert else ""
        out.append(f"Accepts RSA key transport ({rep.rsa_kx_suite}){key}: a recorded session negotiated this way "
                   "opens to anyone who can factor that key, years later.")
    elif rep.rsa_kx is False:
        out.append("Refuses RSA key transport: a factoring break can't open recorded sessions.")
    if rep.cert:
        k = rep.cert
        if k.algorithm.startswith("RSA"):
            out.append(f"Certificate key {k.describe()}: a factoring break would let someone impersonate the site.")
        elif k.algorithm == "EC":
            out.append(f"Certificate key {k.describe()}: exposed only if elliptic-curve discrete logs fall.")
        if k.signed_with.startswith("RSA"):
            out.append(f"Issuer {k.issuer or '(unnamed)'} signs with {k.signed_with}: the chain also leans on RSA.")
    return out
