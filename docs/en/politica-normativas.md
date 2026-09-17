# Policy manual — standards (compliance)

Back to the [manual](README.md) · related:
[algorithms](politica-algoritmos.md) ·
[how the grade is calculated](como-se-calcula-la-nota.md) ·
[Español](../es/politica-normativas.md).

The **grade** (A+…F) is the tool's own judgement. **Compliance** is different: it
measures a service against a **document somebody else maintains** — Mozilla, BSI, PCI,
NIST… — and answers *pass* / *fail* / *not-assessed* for that one standard. Neither
replaces the other: a service can earn an A and still fail PCI DSS (which requires, say,
a 112-bit minimum strength that the grade does not impose as a hard threshold).

---

## What a profile is

A profile is a standard encoded as data, not code: it lives in its own file under
[`mail_server_checker/data/profiles/`](../../mail_server_checker/data/profiles/README.md).
There are two families, depending on which layer the document governs.

**Crypto/TLS-layer profiles.** Most of them. Because these standards govern the **TLS**
layer, they apply to a mail service (SMTP/IMAP/POP3 over STARTTLS or implicit TLS) exactly
as to any other TLS endpoint. The profile says which TLS versions it permits, which
cipher-suite shapes it forbids or which exact suites it authorises, which groups and
signatures it allows, how strong the certificate key (and the effective strength) must be,
and whether the server must staple OCSP. It is measured **per service**.

**Mail-conformance profiles (`mail-conformance`).** These measure the **domain**, not a
service: they read the mail-authentication layer published in DNS — SPF, DKIM, DMARC,
DNSSEC — and whether the exchangers advertise STARTTLS and signal TLS (DANE or MTA-STS in
*enforce* mode). It is judged **once per domain**, because that policy belongs to the
whole domain, not to each MX. `nist-sp-800-177` is the first.

**One directory per standard, one file per edition.** A specific edition is asked for
by writing it (`--profile ens@2022-05`); a bare id (`--profile ens`) is the edition in
force. Adding next year's is adding a file; last year's stays, to keep measuring against.

---

## How to use it

```sh
./mail-server-checker --list-profiles                       # the available profiles
./mail-server-checker mx.example.com:25 --profile mozilla-modern
./mail-server-checker example.com --profile bsi-tr-02102-2 --profile pci-dss-4
./mail-server-checker example.com --profile nist-sp-800-177   # mail conformance
```

`--profile` is repeatable. A crypto/TLS profile is measured against **each service** and
adds, per service, a `compliance <id>: <status>` line with each requirement that failed.
A `mail-conformance` profile is measured against the **domain**, so its
`compliance <id>: <status>` line hangs off the domain block, not off a service.

---

## The three states

- **pass**: the service satisfies **every** testable rule of the profile.
- **fail**: at least one rule is broken — a violation is proof and settles it.
- **not-assessed**: the profile requires something the scan **could not observe** (e.g.
  a specific suite allowlist when no suite was seen, or — in a mail profile — when the
  domain's policy could not be resolved). A requirement that could not be
  checked has **not** been met: it was skipped, and treating it as a pass would certify
  a server the tool never understood. So *not-assessed* is never counted as *pass*.

---

## The profiles it ships

The **crypto/TLS**-layer ones (ported from the web sibling, which audits the same
transport) are: **Mozilla** (Intermediate and Modern), **BSI** TR-02102-2, **PCI DSS**,
**NIST** SP 800-52r2 and SP 800-131A, **FIPS** 140-3, **CNSA** 1.0, **ENS**, **ANSSI**
and **ISO/IEC** 27002 (control 8.24). To them is added **NIST SP 800-177** ("Trustworthy
Email"), the first mail-specific profile. Each cites the exact section or table of its
document in its `reference` and `notes`; the documents are archived in the standards
warehouse with their SHA-256, and every rule is traced in the development `CITATION_MAP`.

Most are `algorithm-strength` (they measure what the server offers against the
document's rules). `iso-27002-8-24` is `policy-conformance`: ISO/IEC 27002 names no
algorithms, so that profile measures the server against **the tool's own categories**,
flagging whatever the policy rates weak or insecure. `nist-sp-800-177` is
`mail-conformance`: it measures the **domain** against "Trustworthy Email" — SPF, DKIM,
DMARC, DNSSEC, STARTTLS and TLS signalling (DANE or MTA-STS) — the one mail layer that can
today be cited against a policy document.

**What is not here yet:** the SPF/DKIM/DMARC/DANE/MTA-STS **RFCs** are protocol
specifications, not citable conformance policies, so they are not encoded as a profile
(the tool already checks those mechanisms as *findings*, with a grade and warnings). The
**CIS** mail-server benchmarks (Postfix/Exim/Dovecot) do not exist in the CIS catalogue.
The **web-server** profiles (CIS Apache/IIS/NGINX) do not apply to a mail server and are
deliberately left out.
