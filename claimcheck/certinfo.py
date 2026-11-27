"""Just enough DER to read a certificate's public key, its issuer's signature algorithm and the issuer's name."""
from __future__ import annotations

from dataclasses import dataclass

OIDS = {
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.10045.2.1": "EC",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
}
CURVE_OIDS = {
    "1.2.840.10045.3.1.7": "P-256",
    "1.3.132.0.34": "P-384",
    "1.3.132.0.35": "P-521",
}
SIG_OIDS = {
    "1.2.840.113549.1.1.5": "RSA with SHA-1",
    "1.2.840.113549.1.1.11": "RSA with SHA-256",
    "1.2.840.113549.1.1.12": "RSA with SHA-384",
    "1.2.840.113549.1.1.13": "RSA with SHA-512",
    "1.2.840.113549.1.1.10": "RSA-PSS",
    "1.2.840.10045.4.3.2": "ECDSA with SHA-256",
    "1.2.840.10045.4.3.3": "ECDSA with SHA-384",
    "1.2.840.10045.4.3.4": "ECDSA with SHA-512",
    "1.3.101.112": "Ed25519",
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
}
CN = "2.5.4.3"


class DERError(ValueError):
    pass


def tlv(buf: bytes, i: int) -> tuple[int, int, int]:
    """(tag, start of value, end of value) of the element at i."""
    if i + 2 > len(buf):
        raise DERError("truncated")
    tag, length = buf[i], buf[i + 1]
    i += 2
    if length & 0x80:
        n = length & 0x7F
        if n == 0 or n > 4 or i + n > len(buf):
            raise DERError("bad length")
        length = int.from_bytes(buf[i:i + n], "big")
        i += n
    if i + length > len(buf):
        raise DERError("truncated value")
    return tag, i, i + length


def children(buf: bytes, start: int, end: int) -> list[tuple[int, int, int]]:
    out, i = [], start
    while i < end:
        t, s, e = tlv(buf, i)
        out.append((t, s, e))
        i = e
    return out


def oid(raw: bytes) -> str:
    if not raw:
        raise DERError("empty OID")
    parts = [raw[0] // 40, raw[0] % 40] if raw[0] < 80 else [2, raw[0] - 80]
    value = 0
    for byte in raw[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(value)
            value = 0
    return ".".join(map(str, parts))


@dataclass
class CertKey:
    algorithm: str  # RSA, EC, Ed25519, ML-DSA-65, ...
    detail: str  # "2048 bits", "P-256"
    signed_with: str  # the issuer's signature algorithm
    issuer: str

    @property
    def quantum_vulnerable(self) -> bool:
        return not self.algorithm.startswith("ML-DSA")

    def describe(self) -> str:
        return f"{self.algorithm} {self.detail}".strip()


def _name_cn(buf: bytes, start: int, end: int) -> str:
    for _, s, e in children(buf, start, end):  # SET OF
        for _, s2, e2 in children(buf, s, e):  # SEQUENCE {type, value}
            parts = children(buf, s2, e2)
            if len(parts) == 2 and parts[0][0] == 0x06 and oid(buf[parts[0][1]:parts[0][2]]) == CN:
                return buf[parts[1][1]:parts[1][2]].decode("utf-8", "replace")
    return ""


def parse(der: bytes) -> CertKey:
    t, s, e = tlv(der, 0)
    if t != 0x30:
        raise DERError("not a certificate")
    cert = children(der, s, e)
    if len(cert) < 3:
        raise DERError("not a certificate")
    tbs = children(der, cert[0][1], cert[0][2])
    sig_alg = oid(der[children(der, cert[1][1], cert[1][2])[0][1]:children(der, cert[1][1], cert[1][2])[0][2]])
    k = 1 if tbs and tbs[0][0] == 0xA0 else 0  # optional [0] version
    issuer, spki = tbs[k + 2], tbs[k + 5]
    alg_seq, key_bits = children(der, spki[1], spki[2])
    alg_parts = children(der, alg_seq[1], alg_seq[2])
    alg_oid = oid(der[alg_parts[0][1]:alg_parts[0][2]])
    name = OIDS.get(alg_oid, alg_oid)
    detail = ""
    if name in ("RSA", "RSASSA-PSS"):
        bits = der[key_bits[1] + 1:key_bits[2]]  # skip the unused-bits byte
        _, rs, re_ = tlv(bits, 0)
        modulus = children(bits, rs, re_)[0]
        detail = f"{int.from_bytes(bits[modulus[1]:modulus[2]], 'big').bit_length()} bits"
    elif name == "EC" and len(alg_parts) > 1 and alg_parts[1][0] == 0x06:
        curve = oid(der[alg_parts[1][1]:alg_parts[1][2]])
        detail = CURVE_OIDS.get(curve, curve)
    return CertKey(name, detail, SIG_OIDS.get(sig_alg, sig_alg), _name_cn(der, issuer[1], issuer[2]))
