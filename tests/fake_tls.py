"""A stand-in TLS server for the tests: it parses the probe's ClientHello and answers with a scripted first flight."""
from __future__ import annotations

import os
import socket
import struct
import threading

from claimcheck import tlsprobe

DATA = os.path.join(os.path.dirname(__file__), "data")


def fixture(name: str) -> bytes:
    with open(os.path.join(DATA, name), "rb") as fh:
        return fh.read()


def parse_client_hello(record: bytes) -> dict:
    rtype, version, length = struct.unpack("!BHH", record[:5])
    assert rtype == 22 and len(record) == 5 + length, "not one handshake record"
    hs = record[5:]
    assert hs[0] == 1
    body = hs[4:4 + int.from_bytes(hs[1:4], "big")]
    i = 2 + 32
    sid = body[i + 1:i + 1 + body[i]]
    i += 1 + body[i]
    n = struct.unpack("!H", body[i:i + 2])[0]
    suites = [struct.unpack("!H", body[i + 2 + k:i + 4 + k])[0] for k in range(0, n, 2)]
    i += 2 + n
    i += 1 + body[i]
    exts, end = {}, i + 2 + struct.unpack("!H", body[i:i + 2])[0]
    i += 2
    while i < end:
        kind, m = struct.unpack("!HH", body[i:i + 4])
        exts[kind] = body[i + 4:i + 4 + m]
        i += 4 + m
    out = {"record_version": version, "legacy_version": struct.unpack("!H", body[:2])[0], "session_id": sid,
           "suites": suites, "extensions": exts}
    if 0 in exts:
        out["sni"] = exts[0][5:].decode()
    if 10 in exts:
        g = exts[10][2:]
        out["groups"] = [struct.unpack("!H", g[k:k + 2])[0] for k in range(0, len(g), 2)]
    if 51 in exts:
        ks, shares, k = exts[51][2:], {}, 0
        while k < len(ks):
            grp, m = struct.unpack("!HH", ks[k:k + 4])
            shares[grp] = ks[k + 4:k + 4 + m]
            k += 4 + m
        out["shares"] = shares
    if 43 in exts:
        v = exts[43][1:]
        out["versions"] = [struct.unpack("!H", v[k:k + 2])[0] for k in range(0, len(v), 2)]
    return out


def record(rtype: int, payload: bytes) -> bytes:
    return struct.pack("!BHH", rtype, 0x0303, len(payload)) + payload


def handshake(mtype: int, body: bytes) -> bytes:
    return bytes([mtype]) + len(body).to_bytes(3, "big") + body


def server_hello(cipher: int, *, version: int | None = 0x0304, group: int | None = None, share_len: int = 0,
                 hrr: bool = False, session_id: bytes = b"") -> bytes:
    exts = b""
    if version:
        exts += struct.pack("!HHH", 43, 2, version)
    if group is not None:
        data = struct.pack("!H", group) if hrr else struct.pack("!HH", group, share_len) + os.urandom(share_len)
        exts += struct.pack("!HH", 51, len(data)) + data
    rnd = tlsprobe.HRR_RANDOM if hrr else os.urandom(32)
    body = (struct.pack("!H", 0x0303) + rnd + bytes([len(session_id)]) + session_id
            + struct.pack("!HB", cipher, 0) + struct.pack("!H", len(exts)) + exts)
    return handshake(2, body)


def certificate(der: bytes) -> bytes:
    entry = len(der).to_bytes(3, "big") + der
    return handshake(11, len(entry).to_bytes(3, "big") + entry)


def alert(code: int) -> bytes:
    return record(21, bytes([2, code]))


class FakeServer:
    """Answers each connection with respond(parsed_client_hello) -> bytes to send (or None to just close)."""

    def __init__(self, respond):
        self.respond = respond
        self.hellos: list[dict] = []
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with conn:
                conn.settimeout(5)
                data = b""
                try:
                    while len(data) < 5 or len(data) < 5 + struct.unpack("!H", data[3:5])[0]:
                        chunk = conn.recv(65536)
                        if not chunk:
                            break
                        data += chunk
                    hello = parse_client_hello(data)
                    self.hellos.append(hello)
                    out = self.respond(hello)
                    if out:
                        conn.sendall(out)
                except (OSError, AssertionError, struct.error):
                    pass

    def close(self):
        try:
            self.sock.shutdown(socket.SHUT_RDWR)  # wakes the thread blocked in accept()
        except OSError:
            pass
        self.sock.close()
