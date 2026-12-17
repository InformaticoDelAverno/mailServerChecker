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
./mail-server-checker example.com --profile all             # every shipped profile
```

**Without `--profile` no standard is evaluated.** Measuring against a standard is the
auditor's decision -- each one says different things, and not all of them apply to the
same estate -- so the tool does not choose for you: where the section would go it
prints one line recalling how to ask for it ("Standards conformance: not assessed.
Use `--profile <id>` ... or `--profile all`").

`--profile` is repeatable, takes several comma-separated ids, and accepts `all` as a
shorthand for "every shipped profile". A crypto/TLS profile is measured against **each
service** and adds, per service, the "Standards conformance" section with the
requirements it breaks. A `mail-conformance` profile is measured against the
**domain**, so its section hangs off the domain block, not off a service.

In that section, **what fails comes first**: each failing profile, and under it each
broken requirement with the **rule text quoted**, exactly as the standard publishes it
(which is why it appears in the standard's own language). Then the passing profiles are
listed together on a single line, and the not-assessed ones on another. In the HTML
report, a section of more than six rows is collapsed.

---

## The three states

- **pass**: the service satisfies **every** testable rule of the profile.
- **fail**: at least one rule is broken — a violation is proof and settles it.
- **not-assessed**: the profile requires something the scan **could not observe** (e.g.
  a specific suite allowlist when no suite was seen, or — in a mail profile — when the
  domain's policy could not be resolved). A requirement that could not be
  checked has **not** been met: it was skipped, and treating it as a pass would certify
  a server the tool never understood. So *not-assessed* is never counted as *pass*. The
  same when the service's scan was incomplete: if something the rules depend on could not
  be measured (the versions, the suites, the groups, the signatures, the certificate...),
  the profile is *not-assessed*, naming what was missing, unless what was measured
  already fails it.

---

## The profiles it ships

The **crypto/TLS**-layer ones are: **Mozilla** (Intermediate and Modern), **BSI** TR-02102-2, **PCI DSS**,
**NIST** SP 800-52r2 and SP 800-131A, **FIPS** 140-3, **CNSA** 1.0 and 2.0, **ENS**, **ANSSI**
and **ISO/IEC** 27002 (control 8.24). To them is added **NIST SP 800-177** ("Trustworthy
Email"), the first mail-specific profile. Each cites the exact section or table of its
document in its `reference` and `notes`; the documents are archived in the standards
warehouse with their SHA-256, and every rule is traced in the development `CITATION_MAP`.

**CNSA 2.0** (`cnsa-2.0@draft-06`) encodes the NSA authors' TLS 1.3 profile,
draft-becker-cnsa2-tls-profile-06, still an IETF Internet-Draft: TLS 1.3 only,
`TLS_AES_256_GCM_SHA384` only, pure ML-KEM-1024 only (`MLKEM1024`; the hybrid
`SecP384r1MLKEM1024` does not count, §7.2.1), ML-DSA-87 signatures and certificate, a CRL or
OCSP pointer in the leaf (§11), no 0-RTT (§12) and `require_post_quantum`: a server with no
post-quantum group at all, or with no TLS 1.3, fails. No mail server meets it today: it
measures the migration gap, not a misconfiguration.

Most are `algorithm-strength` (they measure what the server offers against the
document's rules). `iso-27002-8-24` is `policy-conformance`: ISO/IEC 27002 names no
algorithms, so that profile measures the server against **the tool's own categories**,
flagging whatever the policy rates weak or insecure. `nist-sp-800-177` is
`mail-conformance`: it measures the **domain** against "Trustworthy Email" — SPF, DKIM,
DMARC, DNSSEC, STARTTLS and TLS signalling (DANE or MTA-STS) — the one mail layer that can
today be cited against a policy document. STARTTLS is required on every MX too: one that was not reached leaves STARTTLS **not
assessed**, by name, never passed nor failed. TLS signalling is required **on every MX** of the
domain (Rec. 5-3, p. 69): every host of the MX RRset, also one the scan could not reach or
did not try (past the cap of ten). A reachable MX is protected by DANE when its certificate
matches a DNSSEC-authenticated TLSA record; one that did not answer, only by what is known
without connecting — an authenticated TLSA record, or its established absence — or by
MTA-STS. MTA-STS counts exactly as the STARTTLS-STRIPPABLE check counts it
(`mtasts.protects`): a single `_mta-sts` record (RFC 8461 §3.1), `enforce`, a policy
certificate that validated (§3.3) and the MX in its `mx` list (§4.1); the same rule applies
to `require_mta_sts`. An MX nothing is known about, or a policy whose certificate was not
checked (no trust store, `--no-trust`, a retrieval without an answer) or whose fetch got no
answer (it may be in `enforce`), leaves the requirement **not assessed**, naming the
hosts, never passed. DKIM counts only with a non-revoked RSA key of at least 2048 bits
(Rec. 4-3, p. 37, and table 4-3: Ed25519 is not approved for federal use), an SPF that
authorises anybody (`+all`, a range wider than /8 or /16, an `a`/`mx` with such a prefix
length like `a/0`, an `include` of such a record) does not count as SPF, and when DNSSEC could not be verified the
requirement is **not assessed**, never passed.

**Every category a standard regulates has its rule.** A test walks the profiles with the list
of what each standard regulates (versions, suites, groups and DH, signatures, certificate,
revocation, 0-RTT, extensions, renegotiation, post-quantum) and fails if a profile lacks the
rule for one of them; a new profile does not ship before what its standard regulates is
declared. Groups are covered by a group rule or by the minimum strength
(`minimum_security_strength`, which a P-192 or a 1024-bit DHE prime does not reach); where the
standard gives no single figure (ANSSI, Mozilla) there are key-exchange size rules of their
own: `groups.min_ec_bits` (the curve, or the classical half of a hybrid) and
`groups.min_dh_bits` (the `ffdhe*` groups and the measured `DHE-<bits>` prime). ANSSI-PG-083
requires 2048 bits of the prime (RègleLogDiscretGFp, p. 29) and 250 of the curve
(RègleCourbeElliptiqueGFp, p. 30) in the key exchange too, not only in the certificate key;
Mozilla 5.7, `ecdh_param_size` 256 and `dh_param_size` 2048 (Modern takes no finite-field
group), and also its configuration's certificate types and signatures
(`certificate_types`, `certificate_signatures`). NIST SP 800-52r2 requires secure
renegotiation and the extended master secret (§3.4.1), OCSP stapling when the leaf names a
responder (§3.4.1.5) and no 0-RTT (§3.4.3.2); BSI TR-02102-2, secure renegotiation, the
extended master secret and Encrypt-then-MAC (only where a CBC suite is offered), no 0-RTT
(§3.4.1), and that the server refuse a renegotiation the client starts (§3.3.4.1).

**What only the active probes measure is not assessed without them.** Whether the server
refuses a client-initiated renegotiation (BSI) is only asked by the active probe, and the
leaf's revocation, which the certificate class of `iso-27002-8-24` reads, is only fetched by
the active probes (OCSP and CRL). Without `--active` those rules leave the profile **not
assessed**, with the reason, never *pass*. The same when the probes ran and one asked nothing
(it did not complete its hello, or its measure was lost): **one list** of what was not measured
holds for every rule of every profile, with no exception for the active probes, and any entry
of it leaves the profile not assessed (a test walks every profile with every entry).

**What is not here yet:** the SPF/DKIM/DMARC/DANE/MTA-STS **RFCs** are protocol
specifications, not citable conformance policies, so they are not encoded as a profile
(the tool already checks those mechanisms as *findings*, with a grade and warnings). The
**CIS** mail-server benchmarks (Postfix/Exim/Dovecot) do not exist in the CIS catalogue.
The **web-server** profiles (CIS Apache/IIS/NGINX) do not apply to a mail server and are
deliberately left out.
