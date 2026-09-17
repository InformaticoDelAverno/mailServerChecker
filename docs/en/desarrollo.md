# Development

> **Español:** this guide is also available in [Spanish](../es/desarrollo.md).

How the tool is built inside, and what is asked of any change. mailServerChecker
is the third sibling of the `checkers` family (alongside `sshCryptoChecker` and
`webServerCryptoChecker`) and shares its quality bar.

## The principles

- **Zero runtime dependencies.** Only the Python standard library. There is no
  `import ssl`, no external DNS client, no crypto library: the TLS engine, the DNS
  resolver with DNSSEC validation and the cryptographic primitives are all
  hand-rolled. The only dev dependency is `coverage`.
- **Python 3.9 onward.** The code is written for 3.9; CI runs the suite on a real
  3.9.
- **Hard gates, not advice.** `ruff` and `mypy` (strict) at **zero** warnings, and
  **100% coverage** of statements *and* branches, with no exclusions. These are not
  goals: a change that breaks them does not land.

## The package map

`mail_server_checker/` splits into two halves:

**The shared engine**, ported byte-for-byte from the web sibling (same code, same
tests): the primitives in `crypto/`, the TLS engine in `tls/` (wire codec, probe,
enumeration of versions/suites/groups/signatures, the 1.2 and 1.3 handshakes,
feature and active-vulnerability detection), the certificate analysis in `pki/`
(X.509, chain, trust, CT, OCSP, CRL, ROCA), and `resolver.py` + `dnssec.py`
(iterative resolution and DNSSEC validation up to the IANA root anchor). These
files are kept **identical** to the web's by hand.

**The mail-specific layer**: the per-protocol STARTTLS dialogue (`smtp.py`,
`imap.py`, `pop3.py`, over `starttls.py`), the mail DNS client (`dns.py`: MX, TXT,
TLSA and the DANE evaluation), the five policies (`spf.py`, `dkim.py`, `dmarc.py`,
`mtasts.py`, `tlsrpt.py`), the orchestrator (`scanner.py`), and the grade
(`policy.py` over `data/algorithms.json`, `assessment.py`, `strength.py`,
`vulnerabilities.py`). On top, three interfaces (`cli.py`, `mcp/`, `web/`) and the
report formats (`reporting/`).

**The `connect` seam.** So that the engine's same TLS enumeration works over both
implicit TLS and a STARTTLS upgrade, the probe accepts an optional `connect`
parameter — a connection opener — that defaults to a direct connection, and that
the mail transport layer fills in with one that drives the STARTTLS dialogue and
returns the already-primed socket. It is the engine's only divergence from the
web's, and it is recorded as the family's convergence debt.

## The twins

Because the three projects share that hand-rolled engine, a consultative script in
the parent directory (`check-twin-drift.py`) compares the twin files across the
three clones and flags drift. It is not a gate: it only reads and always exits
successfully. The rule is that the twins are kept **the same**; when one has to
change in one, it changes in all.

## Running the tests

Standard library only:

```sh
python -m unittest discover -s tests -t .
```

With branch coverage (the gate):

```sh
python -m coverage run --branch --source=mail_server_checker -m unittest discover -s tests -t .
python -m coverage report -m       # must read 100%
```

The suite carries **meta-suites** that watch themselves: `test_documentation`
(every directory with a versioned file has a README naming it, and no broken
links), `test_portability` (every `.py` parses and every module imports),
`test_packaging` (the version is declared once), `test_release` (`make dist`
produces a sound public tree) and `test_coverage_gates` (that `.coveragerc` has not
been loosened and that no test is shadowed by another of the same name).

## The public distribution

`make dist` (which runs `tools/release.py`) assembles the **public** tree — the
package, the launcher, the docs and the container files — leaving out the internal
parts (tests, lab, tooling) and verifying that no docs link is broken, that no page
is orphaned, that no private infrastructure leaks, and that `docs/es` and `docs/en`
carry the same files. It never uploads anything: it only writes under `dist/`.

## The language conventions

User prose is written in **both languages** (Spanish and English), paired by
filename. Code comments and the keys of machine formats (JSON, SARIF…) are in
**English**. The internal-code READMEs (`tests/`, `tools/`, `lab/`) are in Spanish
and marked **Internal**.
