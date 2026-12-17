# `data/profiles/` — the standards

A standard is not code of this tool: it is a document somebody else maintains
and revises on its own calendar. So:

- **The directory is the standard's id.**
- **Each file inside it is one edition**, asked for by writing it:
  `--profile ens@2022-05`.
- A bare id (`--profile ens`) means **the edition in force**.
- With more than one edition, exactly one declares `"current": true`; the loader
  refuses if none or several do, because which edition is in force is precisely
  what a compliance tool must not guess.

These are the **cryptographic** standards — the rules a TLS transport must meet —
so a mail service (SMTP/IMAP/POP3 over STARTTLS or implicit TLS) is judged by
exactly the same rules as any other TLS endpoint. A profile says which protocol
versions it permits (`protocols.allow`/`disallow`), which cipher-suite shapes it
forbids (`cipher_tags.disallow`) or which exact suites it authorises
(`cipher_suites.allow`), which key-exchange groups and signature algorithms it
allows or forbids, how strong a certificate key and the effective security
strength must be, and whether the server must staple OCSP. Adding next year's
edition is adding a file; last year's stays put, to keep measuring against.

Every rule traces to an exact section/table of a real document, quoted in the
profile's `reference` and `notes` and in the development `CITATION_MAP`; the
documents themselves are archived in the standards warehouse with their SHA-256.
Profiles are selected with `--profile <id>` or `--profile <id>@<edition>`
(repeatable) and listed with `--list-profiles`. When the scan cannot see enough to
judge, the result is *not-assessed*, never *pass*.

`reference` and `summary` are what a reader is shown (`--list-profiles`, `--explain`, the
JSON); `reference_es` and `summary_es` say them in Spanish. `notes` are the encoder's
working notes: not shown in `--explain`, carried by the JSON report, which takes `notes_es`
when the report is in Spanish (prose in a machine format goes in the report's language).

The mail-specific standards (NIST SP 800-177, the mail RFCs, CIS mail-server
benchmarks) are not encoded yet — they await their corpus in the warehouse; the
web-server profiles (CIS Apache/IIS/NGINX) do not apply to a mail server and are
deliberately absent.

## Subdirectorios

Un directorio por norma, un fichero por edición. La edición codificada hoy y la
fuerza de seguridad mínima que exige (cuando el documento nombra una):

| Directorio | Norma | Autoridad | Edición | Mínimo |
|---|---|---|---|---|
| [`anssi/`](anssi/README.md) | ANSSI-PG-083 | ANSSI (France) | `pg-083-v3-00` | — (lista negra) |
| [`bsi-tr-02102-2/`](bsi-tr-02102-2/README.md) | BSI TR-02102-2 | BSI (Germany) | `2026-01` | 120 bits |
| [`cnsa-1.0/`](cnsa-1.0/README.md) | CNSA 1.0 | NSA | `2016` | 192 bits |
| [`cnsa-2.0/`](cnsa-2.0/README.md) | CNSA 2.0 | NSA | `draft-06` | 192 bits |
| [`ens/`](ens/README.md) | ENS (Esquema Nacional de Seguridad) | CCN (Spain) | `2022-05` | 128 bits |
| [`fips-140-3/`](fips-140-3/README.md) | FIPS 140-3 | NIST | `annex-a` | 112 bits |
| [`iso-27002-8-24/`](iso-27002-8-24/README.md) | ISO/IEC 27002 8.24 | ISO/IEC | `2022` | — (conformidad) |
| [`mozilla-intermediate/`](mozilla-intermediate/README.md) | Mozilla TLS — Intermediate | Mozilla | `5-7` | — (lista negra) |
| [`mozilla-modern/`](mozilla-modern/README.md) | Mozilla TLS — Modern | Mozilla | `5-7` | — (lista negra) |
| [`nist-sp-800-131a/`](nist-sp-800-131a/README.md) | NIST SP 800-131A Rev. 2 | NIST | `rev-2-2019` | 112 bits |
| [`nist-sp-800-52r2/`](nist-sp-800-52r2/README.md) | NIST SP 800-52 Rev. 2 | NIST | `rev-2-2019` | 112 bits |
| [`nist-sp-800-177/`](nist-sp-800-177/README.md) | NIST SP 800-177 (Trustworthy Email) | NIST | `rev-1-2019` | — (correo) |
| [`pci-dss-4/`](pci-dss-4/README.md) | PCI DSS v4.0.1 | PCI Security Standards Council | `v4-0-1` | 112 bits |

## Kinds

Most profiles are `algorithm-strength`: they measure what the server offers
against the document's rules. `nist-sp-800-177` is `mail-conformance`: it is
judged once per **domain** against the published mail-authentication layer
(SPF/DKIM/DMARC/MTA-STS/TLS-RPT) and its exchangers' transport (STARTTLS, DANE,
DNSSEC), not against a single service's cipher suites. `iso-27002-8-24` is
`policy-conformance`: ISO/IEC
27002:2022 names no algorithms (control 8.24 requires only that "Rules for the
effective use of cryptography ... should be defined and implemented"), so the
profile measures the server against *this tool's own policy categories* — the
documented rule set — flagging anything the policy rates weak or insecure.

## A note on allowlists vs. shape-tags

A document that publishes a table of authorised cipher suites (BSI, CNSA, FIPS) is
encoded with `cipher_suites.allow` — a list of exact IANA suite names — rather than
by shape-tag, because a tag cannot tell AES from ChaCha20 and these documents turn
precisely on that distinction (BSI and FIPS exclude ChaCha20; ENS authorises it). A
document that forbids weak *shapes* (Mozilla's weak-cipher exclusions, PCI/NIST "no
RC4/3DES/…") is encoded with `cipher_tags.disallow`. Both mechanisms are available
and a profile uses whichever its document actually is.
