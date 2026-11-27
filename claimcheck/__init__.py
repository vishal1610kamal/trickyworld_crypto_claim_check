"""claimcheck: check claims that encryption is broken, the way a cryptographer would.

  factors  verify a claimed factorization (RSA challenge numbers built in)
  cost     what a factoring algorithm's proven or heuristic bound means for a key size
  seeds    regenerate the NIST P-curve seeds from 1990s clock readings, then the curves from the seeds
  tls      what a server's handshake would lose if factoring or elliptic-curve logs fell

Standard library only, Python 3.10 or newer.
"""

__version__ = "1.0.0"
