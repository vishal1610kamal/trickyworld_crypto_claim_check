# crypto-claim-check: check "AI broke encryption" claims yourself

On 24 November 2026 Scott Aaronson wrote that he had heard "many, many rumors" that OpenAI or Anthropic were
"sitting on Factoring in P", a fast way to factor the numbers behind RSA. A day later Google posted six
AI-written papers, two of them on factoring. Within hours the internet was asking whether encryption was over.

Rumors are hard to check. Cryptographic claims are not: a factoring break can be proved by posting two numbers,
an algorithm's bound can be put into numbers for a real key size, and a "mystery" in a standard can be reproduced
or not. This tool does those checks, and one more that matters for your own servers:

| Command | What it checks |
|---|---|
| `factors` | Whether claimed factors multiply back to N and are each prime (Baillie-PSW plus random Miller-Rabin rounds). The RSA challenge numbers are built in, with the published factors of RSA-250, RSA-260 (Cognition, 3 September 2026) and RSA-896 (Anthropic's Steve Weis, 19 September 2026). RSA-1024 and RSA-2048 have none. |
| `cost` | What each factoring bound gives for a key size, in log2 of operations: trial division, Harvey's proven N^(1/5), Lenstra-Pomerance's proven L[1/2, 1] (1992), the number field sieve's heuristic L[1/3, 1.923], and the two bounds Google's Cogentic papers claimed to prove on 25 November 2026. |
| `seeds` | Anthropic's 16 October 2026 finding that the NIST curve seeds came from `lrand48()` seeded with 1997-98 timestamps. It regenerates each seed from its own POSIX `lrand48`, compares it with FIPS 186-4, then runs FIPS 186-4's SHA-1 procedure to show each P-curve follows from its seed. |
| `tls` | What a server's handshake would lose if factoring, or elliptic-curve discrete logarithms, fell: whether it negotiates the hybrid post-quantum group X25519MLKEM768 (RFC 10024), whether it still accepts RSA key transport (`TLS_RSA_WITH_*`), and the certificate's key and issuer. |

Python 3.10 or newer, standard library only. This is the code behind the TrickyWorld article
[Factoring in P: Is the AI Encryption Rumor True?](https://www.trickyworld.in/artificial-intelligence-machine-learning/factoring-in-p-ai-encryption-rumor/).

## Run it

```
git clone https://github.com/vishal1610kamal/trickyworld_crypto_claim_check
cd trickyworld_crypto_claim_check

python3 -m claimcheck factors RSA-896            # the published factors: valid in a few ms
python3 -m claimcheck factors RSA-2048           # nothing published (exit 2)
python3 -m claimcheck factors RSA-2048 <p> <q>   # check someone's claim
python3 -m claimcheck factors 15 3 5             # any number
python3 -m claimcheck cost 1024 2048
python3 -m claimcheck seeds
python3 -m claimcheck tls example.com            # your own server
python3 -m claimcheck tls --file hosts.txt --csv out.csv
```

`tls` exit codes: `0` hybrid key exchange and no RSA key transport, `1` no hybrid group, `2` RSA key transport
accepted, `3` no usable answer.

## What the output looks like

```
$ python3 -m claimcheck factors RSA-896
RSA-896: 896 bits, 270 digits
  factor   448 bits  6366067297...9200557919
  factor   448 bits  6472181611...4752513489
  VALID: the product equals N and every factor is prime (17.8 ms)

$ python3 -m claimcheck cost 2048
RSA-2048: log2 of the operation count each bound gives (o(1) terms ignored)
  Trial division                  2^ 1024.0   proven, deterministic
  Harvey's exponent-1/5 method    2^  409.6   proven, deterministic
  Lenstra-Pomerance class groups  2^  146.4   proven, randomized
  General number field sieve      2^  116.9   heuristic (used for every record)
  Cogentic deterministic          2^ 1000.9   claimed proof, 25 Nov 2026, unreviewed
  Cogentic Las Vegas              2^ 6382.1   claimed proof, 25 Nov 2026, unreviewed
  Fastest bound with a proof: Lenstra-Pomerance class groups, 2^30 times the sieve's figure.
  Cogentic's L[1/3, 105] beats the 1992 proven L[1/2, 1] only above about 6.07e+13 bits.
```

The `cost` figures read the formulas literally and ignore the o(1) terms the notation hides, so they are orders
of magnitude, not prices. The Cogentic paper says its constants (105 and 40) were picked for clarity, not
optimised; its result is about the shape of the curve, which is why it matters to theorists and not to RSA keys.

```
$ python3 -m claimcheck seeds
Seeds regenerated from srand48(<UTC time>) and lrand48(), compared with FIPS 186-4 Appendix D.1.2:
  P-256  1997-08-16 01:52:34 #1842  c49d360886e704936a6678e1139d26b7819f7e90  MATCH
         SHA-1(seed) gives the published c: yes; b^2*c = -27 mod p: yes
  ...
  B-163  85e25bfe5c86226cdb12016f7553f9d0e693a268  still unexplained (no timestamp reported)
```

All nine seeds Anthropic explained for the NIST P- and B-curves regenerate; B-163 is the one Anthropic could not.

## How `tls` probes

Python's `ssl` module can't offer ML-KEM unless it runs on OpenSSL 3.5 or later, so the key-exchange and
RSA probes build their ClientHello by hand and stop at the server's first flight:

- **Key exchange:** a browser-like TLS 1.3 offer of X25519MLKEM768, X25519, P-256 and P-384, with a 1,216-byte
  hybrid key share (a 1,184-byte ML-KEM-768 encapsulation key, then 32 bytes of X25519, in RFC 10024's order).
  Servers must run FIPS 203's modulus check on the key, so every coefficient is kept below 3,329; nobody holds a
  decapsulation key for it, and no handshake is ever completed. The X25519 halves are real public keys
  (RFC 7748). Random bytes are not: about half of all 32-byte values are points on the curve's twist, and one
  server we tested rejected 11 of 12 hellos carrying random X25519 bytes with `illegal_parameter`, then accepted
  all 7 that carried real keys. A browser never sends random bytes, so only real keys show what visitors get. TLS 1.2 servers are followed to their
  ServerKeyExchange to read the curve. If the big hello gets no answer, a classical one is tried, and the
  report says so.
- **RSA key transport:** a TLS 1.2 offer of `TLS_RSA_WITH_*` suites only. A server that accepts reveals the RSA
  certificate it uses for them (in TLS 1.2 the Certificate message is sent in the clear). Sessions that old
  clients negotiate this way can be decrypted later by anyone who can factor that key.
- **Certificate:** an ordinary handshake through `ssl`, to read the key a modern client is given and the issuer's
  signature algorithm.

`results/` holds the 27 November 2026 run behind the article: 45 hosts (Indian banks, government sites,
payment and shopping sites, and global reference points), one connection per probe. It is a snapshot from one
vantage point in India; CDNs can answer differently elsewhere.

**Probe only servers you own or are allowed to test.** Each probe is a single handshake, the same first message
any browser sends.

## Tests

```
python3 -m unittest            # 40 offline tests (2 live ones skip), Python 3.10 to 3.12
CLAIMCHECK_LIVE=1 python3 -m unittest tests.test_live   # also probes two public sites
```

The offline tests check the primality test against Carmichael numbers and strong pseudoprimes, the published
factorizations against the finders' own posts, `lrand48` against the C library's, every seed and P-curve against
FIPS 186-4, X25519 against RFC 7748's test vectors, the ClientHello against RFC 10024's sizes, the encapsulation key against FIPS 203's modulus check, and
the probe against a stand-in TLS server (hybrid, classical, HelloRetryRequest, TLS 1.2, RSA key transport,
fragmented flights, alerts, silent closes).

## Sources

- Scott Aaronson, [comment #23](https://scottaaronson.blog/?p=10362#comment-2044495) (24 November 2026) and
  [HOLY SHIT HOLY SHIT HOLY SHIT HOLY SHIT](https://scottaaronson.blog/?p=10379) (25 November 2026)
- Google Research, [Cogentic research papers](https://github.com/google-research/google-research/tree/master/cogentic_research_papers) (25 November 2026)
- Anthropic, [Discovering cryptographic weaknesses with Claude](https://www.anthropic.com/news/discovering-cryptographic-weaknesses) (28 July 2026) and [Claude reveals ECDSA curve origins](https://www.anthropic.com/research/ecdsa-curve-origins) (16 October 2026)
- Eric Lu, [Factoring RSA-260](https://cognition.com/blog/factoring-rsa-260) (9 September 2026); Stephen A. Weis, [RSA-896](https://saweis.net/posts/rsa-896.html) (September 2026)
- NIST, [FIPS 186-4](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-4.pdf), Appendix D; [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) (August 2026)

MIT licence.
