# How the grade is worked out

> **Español:** this guide is also available in [Spanish](../es/como-se-calcula-la-nota.md).

Each transport service (each MX on its port) gets a **grade from A+ to F** and a
**verdict** (secure / acceptable / weak / insecure). This guide explains, step by
step, how they are reached. Everything the tool treats as "recommended", "weak" or
"insecure" lives in an editable data file (`data/algorithms.json`), not in code:
changing the criterion is editing that file.

## The shortcut: no STARTTLS, F

Before anything is measured there is a hard cut: a service that offers **no
STARTTLS** (and no implicit TLS) carries mail in the clear, so there is no
transport security to weigh. It is graded **F / insecure** outright and the
`NO-STARTTLS` finding is raised. Everything below applies only to a service that
does reach TLS.

## Step 1 — classify what is offered

Once inside TLS, the tool enumerates what the server offers and sorts it into
**five classes**:

- **protocol** — the TLS versions (1.3, 1.2, 1.1…).
- **cipher** — the cipher suites.
- **group** — the key-exchange groups (curves, DH, PQ).
- **signature** — the signature schemes.
- **certificate** — the leaf the server presents.

Each item is classified into a **category**, per the policy:

| Category | What it means |
|---|---|
| **Recommended** | The modern, correct option. |
| **Acceptable** | Valid, without being the best. |
| **Weak** | Discouraged; attackable with effort. |
| **Insecure** | Broken; must not be offered. |
| *Informational / unknown* | Does not score: the grade measures what the policy has an opinion about. |

An attacker negotiates the **worst** thing allowed, so each class takes the
category of its **worst** item (for example, offering TLS 1.3 **and** SSL 3.0
leaves the "protocol" class at *insecure*).

## Step 2 — from categories to a score

Each category has a **score** (for example recommended = 100, acceptable = 80…),
also in the policy file. A class's score is that of its worst category. The
service's base score is the **weighted average** of the five classes, with the
**weights** the policy gives each one (protocol and cipher weigh more than, say,
the signature).

A class with nothing classified in it (all informational or unknown, or nothing
enumerated) does not score and leaves the average. The average is rounded to a whole
number.

That average, from 0 to 100, is turned into a **letter** by a banded scale (A+ for
the highest, down to F).

## Step 3 — the caps

A good average must not hide a serious weakness. So certain conditions **cap** the
grade from above, however high the average was:

- any **insecure** item offered (at most F);
- **SSLv2** or **SSLv3** supported (F);
- offering **no** TLS 1.2 or higher (F);
- supporting TLS 1.0 / 1.1, retired (C);
- an **invalid certificate**: expired, revoked, whose name does not match the host or
  whose chain does not reach a trusted root (F);
- a **self-signed** certificate (C).

Each cap sets a ceiling; every cap that holds applies and the most severe one wins. A cap
only lowers the grade, never raises it. The exact conditions, with computed examples, are
in [scoring and grades](politica-puntuacion.md).

## The verdict and the strength

- The **verdict** (secure / acceptable / weak / insecure) comes from the **worst
  category** across all the classes: it is "the worst thing on the table". Also, an F
  is always **insecure** (an invalid certificate, for instance, caps to F though its
  class is only weak). A service that does not answer has no grade: its verdict is
  "error".
- The **strength in bits** is NIST's *effective security strength* (SP 800-57):
  each class is translated to its equivalent bits — the cipher by its key size, the
  group and signature by theirs, the certificate by the key and the signature hash of
  every leaf and intermediate, of the graded chain **and** of the chains the service
  serves to clients of another key family (the root does not count, as in the grade) —
  and the **minimum** is taken, the weakest link. A certificate that could not be read is
  worth 0 bits. It is a second lens, independent of the letter.

## The certificate

The leaf certificate is checked for, among others, four things that lower its
category: an **RSA key below 2048 bits** (insecure), a **name that does not match** the
host (weak), being **self-signed** (weak) and being **expired** (insecure). A SHA-1, MD5, MD4
or MD2 signature, an EC key under 224 bits, a DSA key, a ROCA key, a revoked certificate (the leaf or an intermediate) or an
intermediate with one of those defects make it insecure; an EKU without `serverAuth`, a
*Key Usage* that forbids the handshake it serves, a leaf that is a CA, a chain with no trusted root and a key or signature the tool does not
recognise make it weak (the full list is in [scoring and grades](politica-puntuacion.md)).
Besides lowering the category, the mismatched name, the expiry, the revocation, the EKU
without `serverAuth`, that *Key Usage* and the untrusted chain (a self-signed leaf the store does not hold
included) are the "invalid certificate" cap (F), and self-signed has its own (C); anything
insecure caps at F by itself. On port 25, a DNSSEC-validated DANE TLSA record that matches
replaces what DANE authenticates (see the manual).

In TLS 1.2 the signature the server chooses for a current client's offer scores; a PKCS#1
v1.5 or a SHA-1 it only uses when the client offers nothing better does not. Such a SHA-1 is the finding `signature-sha1-on-request` (low, no cap); if it chooses it for a usual
offer, it is insecure (detail in [scoring and grades](politica-puntuacion.md)).

If the service holds a certificate per key family (RSA and ECDSA), all are fetched and the
**worst** is judged, because it is the one the clients that can only use it get (detail in
[scoring and grades](politica-puntuacion.md)).

## What does NOT enter this grade: the domain

The A+…F grade is a **service's transport**. The **domain** security layers — SPF,
DKIM, DMARC, MTA-STS, TLS-RPT — do not score here: they are reported separately, as
a list of domain **findings** with a severity (`DMARC-NONE`, `SPF-SOFTFAIL`,
`MTASTS-MISSING`…). They are the two halves of mail security, and the tool keeps
them apart on purpose: the encrypted **channel** on one side, the **domain**
protected against spoofing on the other.
