"""python3 -m claimcheck {factors,cost,seeds,tls} ..."""
from __future__ import annotations

import argparse
import csv
import json
import sys
import time

from . import __version__, cost, factors, seeds, tlsprobe
from .challenges import CHALLENGES


def cmd_factors(a: argparse.Namespace) -> int:
    if a.list:
        for c in CHALLENGES.values():
            state = f"factored by {c.by}" if c.factors else "not factored publicly"
            print(f"{c.name:<9} {c.n.bit_length():>5} bits  {state}")
        return 0
    n, label, published = factors.resolve(a.target)
    claimed = [factors.parse_int(x) for x in a.factors] if a.factors else list(published)
    if not claimed:
        print(f"{label or 'N'}: no factors given, and none have been published. A real break would post them here.")
        return 2
    v = factors.verify(n, claimed, label)
    print("\n".join(v.lines()))
    return 0 if v.ok else 1


def cmd_cost(a: argparse.Namespace) -> int:
    for bits in a.bits:
        print("\n".join(cost.lines(bits)))
    return 0


def cmd_seeds(a: argparse.Namespace) -> int:
    print("\n".join(seeds.lines()))
    ok = all(r.seed_matches and r.c_matches is not False and r.curve_equation is not False
             for r in map(seeds.check, seeds.CURVES))
    return 0 if ok else 1


def _hosts(a: argparse.Namespace) -> list[tuple[str, int]]:
    names = list(a.hosts)
    if a.file:
        with open(a.file, encoding="utf-8") as fh:
            names += [ln.split("#")[0].strip() for ln in fh if ln.split("#")[0].strip()]
    out = []
    for h in names:
        h = h.removeprefix("https://").split("/")[0]
        host, _, port = h.rpartition(":") if h.count(":") == 1 else (h, "", "")
        out.append((host or h, int(port) if port else 443))
    return out


def cmd_tls(a: argparse.Namespace) -> int:
    hosts = _hosts(a)
    if not hosts:
        print("give at least one host, or --file")
        return 2
    reports = []
    for i, (host, port) in enumerate(hosts):
        if i:
            time.sleep(a.delay)
        rep = tlsprobe.check(host, port, a.timeout)
        reports.append(rep)
        if not a.json:
            print(f"{host}:{port}")
            print(f"  TLS {rep.tls_version or '?'}, key exchange {rep.group or '?'}"
                  + (" (post-quantum hybrid)" if rep.hybrid else "")
                  + (f" [{rep.kex_note}]" if rep.kex_note else ""))
            rsa_cert = f", {rep.rsa_kx_cert.describe()} certificate" if rep.rsa_kx_cert else ""
            print("  RSA key transport: " + {True: f"ACCEPTED ({rep.rsa_kx_suite}{rsa_cert})", False: "refused",
                                             None: "unknown"}[rep.rsa_kx])
            if rep.cert:
                print(f"  certificate: {rep.cert.describe()}, signed with {rep.cert.signed_with}"
                      + (f" by {rep.cert.issuer}" if rep.cert.issuer else ""))
            for line in tlsprobe.verdict(rep):
                print("  - " + line)
            for err in rep.errors:
                print("  ! " + err)
    if a.json:
        print(json.dumps([r.row() for r in reports], indent=1))
    if a.csv:
        with open(a.csv, "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=list(reports[0].row()))
            w.writeheader()
            for r in reports:
                w.writerow(r.row())
    worst = 0
    for r in reports:
        if r.errors and not r.group:
            worst = max(worst, 3)
        elif r.rsa_kx:
            worst = max(worst, 2)
        elif not r.hybrid:
            worst = max(worst, 1)
    return worst


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="claimcheck", description=__doc__)
    p.add_argument("--version", action="version", version=f"claimcheck {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    f = sub.add_parser("factors", help="verify a claimed factorization")
    f.add_argument("target", nargs="?", default="RSA-896", help="an RSA challenge name (RSA-896) or a number")
    f.add_argument("factors", nargs="*", help="claimed factors (default: the published ones)")
    f.add_argument("--list", action="store_true", help="list the built-in RSA challenge numbers")
    f.set_defaults(fn=cmd_factors)

    c = sub.add_parser("cost", help="what factoring bounds give for a key size")
    c.add_argument("bits", nargs="*", type=int, default=[2048])
    c.set_defaults(fn=cmd_cost)

    s = sub.add_parser("seeds", help="regenerate the NIST curve seeds and check the curves")
    s.set_defaults(fn=cmd_seeds)

    t = sub.add_parser("tls", help="what a server's TLS loses if factoring or elliptic-curve logs fall")
    t.add_argument("hosts", nargs="*")
    t.add_argument("--file", help="one host per line; # starts a comment")
    t.add_argument("--timeout", type=float, default=8.0)
    t.add_argument("--delay", type=float, default=1.0, help="seconds between hosts")
    t.add_argument("--json", action="store_true")
    t.add_argument("--csv", help="also write a CSV here")
    t.set_defaults(fn=cmd_tls)

    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
