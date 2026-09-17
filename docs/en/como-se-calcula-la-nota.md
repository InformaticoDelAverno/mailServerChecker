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

That average, from 0 to 100, is turned into a **letter** by a banded scale (A+ for
the highest, down to F).

## Step 3 — the caps

A good average must not hide a serious weakness. So certain conditions **cap** the
grade from above, however high the average was:

- any **insecure** item offered;
- **SSLv2** or **SSLv3** supported;
- offering **no** TLS 1.2 or higher;
- supporting TLS 1.0 / 1.1 (retired);
- an **invalid certificate** (expired, or whose name does not match the host) or a
  **self-signed** one.

Each cap sets a ceiling (for example "at most F"); the most severe one wins.

## The verdict and the strength

- The **verdict** (secure / acceptable / weak / insecure) comes from the **worst
  category** across all the classes: it is "the worst thing on the table".
- The **strength in bits** is NIST's *effective security strength* (SP 800-57):
  each class is translated to its equivalent bits — the cipher by its key size, the
  group and signature by theirs, the certificate by its key — and the **minimum** is
  taken, the weakest link. It is a second lens, independent of the letter.

## The certificate

The leaf certificate is checked for four things that lower its category: an **RSA
key below 2048 bits** (weak), a **name that does not match** the host (weak), being
**self-signed** (weak) and being **expired** (insecure). The first three are also
grade caps (see above).

## What does NOT enter this grade: the domain

The A+…F grade is a **service's transport**. The **domain** security layers — SPF,
DKIM, DMARC, MTA-STS, TLS-RPT — do not score here: they are reported separately, as
a list of domain **findings** with a severity (`DMARC-NONE`, `SPF-SOFTFAIL`,
`MTASTS-MISSING`…). They are the two halves of mail security, and the tool keeps
them apart on purpose: the encrypted **channel** on one side, the **domain**
protected against spoofing on the other.
