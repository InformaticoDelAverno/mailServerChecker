# Policy manual — scoring, grades and caps

Back to the [manual](README.md) · related:
[how the grade is calculated](como-se-calcula-la-nota.md) (the short version) ·
[algorithms](politica-algoritmos.md) ·
[suggested configuration](politica-configuracion.md) ·
[Español](../es/politica-puntuacion.md).

This page is the complete reference for **what grade a mail service gets and why**: what
it starts from, what takes points away and how many, the caps, the verdict, what makes
something "insecure", and how the grades of many services and domains are summarised.
Everything below is what [`assessment.py`](../../mail_server_checker/assessment.py) and
the `scoring` block of
[`data/algorithms.json`](../../mail_server_checker/data/algorithms.json) do today; the
numbers in the examples are computed by the engine itself, and a test
(`tests/test_documentation_matches_the_policy.py`) checks they still come out.

---

## What is graded and what is not

- **Each service is graded**: one host on one port (`mx1.example.com:25`,
  `mail.example.com:993`…). A domain with two MX on 25 and a submission server on 587
  gets **three** grades.
- **The domain has no grade of its own.** SPF, DKIM, DMARC, MTA-STS, TLS-RPT, BIMI,
  DNSSEC, the MX records and the rest of the DNS layer are reported as **findings** with
  a severity (`DMARC-NONE`, `SPF-SOFTFAIL`, `MTASTS-MISSING`…), not as points. The domain
  gets an **aggregate verdict** (the worst of its services and of its own findings; see
  below).
- **These take no points away**: findings (no `TLS_FALLBACK_SCSV`, cleartext
  authentication before STARTTLS, a certificate expiring soon…), the strength in bits and
  standards conformance. They are reported and they count for `--fail-on`,
  `--fail-on-insecure` and `--require-profile`, but the score comes **only** from the
  algorithm classes and the certificate.
- **Established vulnerabilities do cap the grade** (passive, confirmed with `--active`,
  or matched on a version whose package revision was checked): a **critical** one leaves
  it at **F** (insecure) and a **high** one at **C** at best, with a verdict no better than
  "weak". **Undetermined** ones (the greeting's version is in the affected range but the
  scan cannot tell whether the package carries the fix) and those that affect the
  **client** or a **local attacker** are listed with their caveat and do not count.

---

## The calculation, in order

1. **Is there TLS?** If the service never negotiated TLS there is nothing to weigh:
   - it answers but **offers no STARTTLS** (and is not implicit TLS): **F**, verdict
     **insecure**, finding `NO-STARTTLS`;
   - it advertises STARTTLS but **refuses it** when asked: **F**, **insecure**,
     `STARTTLS-BROKEN`;
   - it **does not answer**: no grade, verdict **error** (an unreachable service);
   - it answers and accepts STARTTLS but no version could be established: no grade,
     verdict **unknown**.

   With no STARTTLS (or a broken one) the score is **0**: it counts as 0 in the fleet
   average. The other two cases have no score and are not in the average.
2. **Classify what it offers** into five classes —protocol, cipher suite, group,
   signature and certificate— and each item into a category (table below).
3. **Each class is worth the score of its worst item.** An attacker negotiates the worst
   it is allowed: offering TLS 1.3 *and* TLS 1.0 leaves the protocol class "weak".
4. **Weighted mean** of the classes that score, with the `class_weights` weights,
   **rounded to the nearest whole number**: the *base score* (0–100).
5. **From the score to the letter** with the `grades` ladder: the first whose `min` is
   reached, top down.
6. **Caps**: every `grade_caps` condition that holds sets a ceiling; the final letter is
   the **worst** of the ladder's and each cap's. A cap only lowers the grade, never
   raises it. The **final score** is the base held to the ceiling of the final letter (an
   F cannot stay at 80: it is 49 at most), and it is the one the average uses.
7. **Verdict**: the worst category across all classes. And three more rules: **an F is
   always "insecure"**, even when no class is (an invalid certificate, for instance, caps
   to F with its class only "weak"); an established **high** vulnerability leaves it at
   "weak" at best; and an **incomplete scan** (a probe that kept failing on the network)
   leaves it at "unknown" at best, with the `SCAN-INCOMPLETE` finding saying what was not
   measured.

---

## The categories and their points

| Category | Points | What it means |
|---|---|---|
| Recommended (`recommended`) | 100 | The modern, correct choice. |
| Acceptable (`acceptable`) | 80 | Valid, without being the best (TLS 1.2, `rsa_pkcs1_sha256`, CBC). |
| Weak (`weak`) | 40 | Discouraged; attackable with effort (TLS 1.0/1.1, 3DES, SHA-1 in a suite). |
| Insecure (`insecure`) | 0 | Broken; must not be offered (SSL 2/3, RC4, NULL, EXPORT, SHA-1 signatures). |
| Unknown (`unknown`) | — (weighs 40) | What the policy does not recognise **weighs as weak** and raises the `<class>-unknown` finding: something unclassified is never assumed good. |
| Informational | — | **Not scored.** |

A class whose items are all informational (or that has none, for instance because the
groups could not be enumerated) **does not score and leaves the mean**: it neither gives
away 100 nor takes 0. If no class scores, the base is 0.

How each version, suite, group and signature is classified is in
[`politica-algoritmos.md`](politica-algoritmos.md). A suite is judged by the **worst of
its tags** (`aead`, `cbc`, `sha1`, `3des`, `rc4`…).

### The certificate

The leaf certificate is a single item whose category is the **worst** of its defects;
with none, **recommended**:

| Defect | Category |
|---|---|
| RSA (or RSA-PSS) key under 2048 bits | insecure |
| EC key under 224 bits | insecure |
| EC key of 224 bits (P-224) | weak |
| DSA key (any size) | insecure |
| Key type or size not recognised | weak |
| Signed with SHA-1, MD5, MD4 or MD2 (RSASSA-PSS with SHA-1 included) | insecure |
| Signature algorithm not recognised | weak |
| Has an *Extended Key Usage* without `serverAuth` | weak |
| Has a *Key Usage* without `digitalSignature` while the service negotiates TLS 1.3 or ECDHE/DHE suites, which sign the handshake with the key (RFC 8446 §4.4.2.2); or without `keyEncipherment` while the service has only RSA key transport (`TLS_RSA_WITH_*`, RFC 5246 §7.4.2) | weak |
| The leaf is a CA (`CA:TRUE`) | weak |
| The name does not match the host | weak |
| Self-signed | weak |
| The chain does not reach a trusted root (a self-signed leaf the store does not hold included) | weak |
| The chain uses a signature the tool cannot verify | weak |
| An intermediate with one of the key or signature defects above | that defect's |
| Key vulnerable to ROCA | insecure |
| Revoked (authenticated OCSP or CRL, fetched or stapled), the leaf or an intermediate of the chain sent (`CERT-REVOKED`, high, and the invalid-certificate cap) | insecure |
| A signature of the presented chain does not verify under the next certificate's key, with or without a trust store (`CERT-BAD-SIGNATURE`, high, and the invalid-certificate cap) | insecure |
| Expired or not yet valid | insecure |
| Cannot be read (the chain the server presented does not parse: `CERT-UNREADABLE`, high, and the invalid-certificate cap) | insecure |

The key and signature thresholds are NIST SP 800-131A Rev. 2's (tables 2 and 8): below
112 bits, or with SHA-1, a signature is disallowed. With no certificate (none was
obtained) the class does not score. With `--no-trust` trust is not evaluated, so "does not
reach a trusted root" does not apply (the report says so).

**DANE on port 25.** When a DNSSEC-validated TLSA record matches the chain, what DANE
replaces stops counting: with **DANE-EE (3)** the sender authenticates the key and checks
neither name, nor dates, nor chain (RFC 7671 §5.1, RFC 7672 §3.1.1), so the name,
self-signed, trusted-root and expiry checks do not apply; with **DANE-TA (2)** only the
trusted root stops counting (the name is still checked, RFC 7672 §3.1.2). Key, signature,
ROCA and the leaf's revocation always count; an intermediate's, except under DANE-EE, which
uses no chain.

---

**Which certificate.** A server may hold one certificate per key family (Postfix
`smtpd_tls_eccert_file` beside `smtpd_tls_cert_file`, Dovecot `ssl_alt_cert`) and gives
each client the one its offer allows: a client that can only use RSA gets the RSA one, even
a 1024-bit one. So every one is asked for: in TLS 1.3 by offering each family of signature
schemes alone (ECDSA, EdDSA, RSA-PSS, ML-DSA), in TLS 1.2 each family of suites (`_ECDSA_`,
`_RSA_`, `_DSS_`: a Postfix with `smtpd_tls_dcert_file` serves a DSA leaf to DHE-DSS clients). Every distinct chain is judged, with its DANE check, and the one that scores -- in
the certificate class, the caps and DANE -- is the **worst**: first one that fails to
authenticate the server (the "invalid certificate" cap), then the one of the worst category.
The others are named in the informational finding `CERT-OTHER-CHAINS`, and what does not
change the grade is still said of them: one about to expire (`CERT-OTHER-EXPIRING-SOON`) or a
weak intermediate. If one of them does not match the TLSA records, the service's DANE is that
one's: a DANE sender that negotiates that family would not deliver.

## The weights

| Class | Weight |
|---|---|
| Protocol | 3 |
| Cipher suite | 3 |
| Certificate | 3 |
| Group | 2 |
| Signature | 1 |

They need not add up to anything: the mean is divided by the sum of the weights **of the
classes that score**. With all five, the denominator is 12.

---

## The grade ladder

| Grade | Minimum base score |
|---|---|
| A+ | 95 |
| A | 90 |
| B | 80 |
| C | 70 |
| D | 60 |
| E | 50 |
| F | 0 |

---

## The caps

| Condition (`grade_caps`) | Holds when | Ceiling |
|---|---|---|
| `any_insecure_offered` | any item of any class (or the certificate) is **insecure** | F |
| `sslv2_supported` | SSL 2.0 is accepted | F |
| `sslv3_supported` | SSL 3.0 is accepted | F |
| `no_tls12_or_higher` | neither TLS 1.2 nor TLS 1.3 is accepted | F |
| `weak_protocol_supported` | TLS 1.0 or TLS 1.1 is accepted | C |
| `certificate_invalid` | the certificate does not authenticate the server: the name does not match, it is expired, not yet valid or revoked, the chain does not reach a trusted root (a self-signed leaf the store does not hold included), its *Extended Key Usage* does not allow `serverAuth`, or its *Key Usage* forbids the handshake it serves | F |
| `self_signed` | the leaf is self-signed | C |
| `any_critical_vulnerability` | a **critical** vulnerability established against the service (not undetermined, client-side or local ones) | F |
| `any_high_vulnerability` | a **high** (or critical) vulnerability established against the service | C |

**Every** cap that holds applies and the most severe wins. A self-signed leaf with no
trusted root meets `self_signed` (C) and `certificate_invalid` (F): it ends at F. Without
STARTTLS the F comes not from a cap but from step 1.

Ceilings and conditions are edited in `grade_caps`; a condition missing from the file is
not applied.

---

## The verdict, and what makes a service "insecure"

| Verdict | When |
|---|---|
| **secure** | the worst category across all classes is "recommended" |
| **acceptable** | the worst is "acceptable" |
| **weak** | the worst is "weak"; **or** an established high vulnerability is listed |
| **insecure** | the worst is "insecure"; **or** the final grade is F; **or** it offers no STARTTLS; **or** it advertises it and refuses it |
| **unknown** | it answered but there is nothing classified to judge; **or** the scan was incomplete and what was measured was no worse |
| **error** | it did not answer |

"Insecure" is the signal `--fail-on-insecure` gates on (exit 1) and the one
`--fail-on-regression` counts as a regression when it shows up on a new service. Grade
and verdict are read together: a "weak" B is a good mean with something weak on the table
that does not reach a cap.

---

## Worked examples

All with the bundled `algorithms.json`. The engine computes the numbers.

**1. Modern, with TLS 1.2 and a PKCS#1 signature — A, acceptable.** TLS 1.3 and 1.2;
`TLS_AES_128_GCM_SHA256` and `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`; `x25519`;
`rsa_pss_rsae_sha256` and `rsa_pkcs1_sha256`; a valid, trusted RSA 2048 certificate.

| Class | Worst item | Points | Weight |
|---|---|---|---|
| Protocol | TLS 1.2 (acceptable) | 80 | 3 |
| Cipher | recommended | 100 | 3 |
| Group | recommended | 100 | 2 |
| Signature | `rsa_pkcs1_sha256` (acceptable) | 80 | 1 |
| Certificate | recommended | 100 | 3 |

(80·3 + 100·3 + 100·2 + 80·1 + 100·3) / 12 = 1120 / 12 = 93.3 → **93** → **A**. No cap.
Verdict **acceptable** (the worst category).

**2. The same, plus TLS 1.0 and a CBC suite with SHA-1 — D, weak.** Adds TLS 1.0 and
`TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA` (tags `cbc` and `sha1`: weak).
Protocol 40, cipher 40, group 100, signature 80, certificate 100:
(40·3 + 40·3 + 100·2 + 80·1 + 100·3) / 12 = 820 / 12 = 68.3 → **68** → **D**.
`weak_protocol_supported` holds (ceiling C), but D is already worse than C: it stays
**D**. Verdict **weak**.

**3. Flawless cryptography, self-signed certificate — F, insecure.** TLS 1.3 only, AEAD
suites, `x25519`, `rsa_pss_rsae_sha256`; the leaf is self-signed and does not reach a
trusted root (certificate class: weak, 40).
(100·3 + 100·3 + 100·2 + 100·1 + 40·3) / 12 = 1020 / 12 = **85** → **B** on the ladder;
caps `self_signed` (C) and `certificate_invalid` (F): **F**, with a final score of 49
(the F ceiling). No class is insecure, but an F is always **insecure**.

**4. TLS 1.3, ECDSA and a trusted certificate — A+, secure.** Everything recommended:
100 → **A+**, verdict **secure**.

**5. No STARTTLS — F, insecure, 0.** The server answers on 25 and does not advertise
STARTTLS: **F**, **insecure**, `NO-STARTTLS`, and a score of 0, which counts in the
average.

---

## What is measured, and what could not be

The grade only judges what was measured, and nothing that was not can raise it:

- **TLS 1.2 groups and signatures.** Asked whenever the service offers TLS 1.2, also when it
  offers TLS 1.3: TLS 1.3 never signs with PKCS#1 v1.5 or SHA-1 (RFC 8446 §4.2.3) and drops
  the curves before P-256, so a server that speaks both still signs with SHA-1 for a TLS 1.2
  client. What both versions say is merged in the group and signature classes. The
  signatures come from the ECDHE ServerKeyExchange and, when the server has no curve the tool
  knows (DHE only, or curves outside its list), from the DHE one, which is signed the same way
  (RFC 5246 §7.4.3). If a TLS 1.2 service with a signed key exchange (ECDHE, or DHE with a
  certificate) still lets no signature be measured, `signatures` is **not measured** and the
  scan is incomplete: the signature class never drops out of the grade in silence.
- **TLS 1.2 signatures: what it chooses, and what it only gives on request.** In TLS 1.2 the
  server signs with what the client lists. Every scheme is asked for alone (the report lists
  all it accepts), and it is also asked with a current client's offer, in its order: ECDSA,
  then RSA-PSS, then PKCS#1 v1.5, all with SHA-2, and SHA-1 last. What it chooses there scores
  as always. A PKCS#1 v1.5 SHA-2 scheme it only uses if the client offers nothing better is
  listed but **does not score**: it is not its preference, and PKCS#1 with SHA-2 is not
  broken. With SHA-1: if for that offer it **chooses SHA-1**, that is its preference and
  it is insecure: signature insecure (0) and an F cap. The same if, offered each SHA-2 scheme
  it accepts next to the SHA-1 of its family (SHA-2 first, as a client without RSA-PSS
  offers: OpenSSL 1.0.2, an old Java), it ever chooses SHA-1: a server that orders the schemes
  by its own preference may answer the usual offer with RSA-PSS and that client with SHA-1.
  If for all those offers it signs with SHA-2 and
  **signs with SHA-1 only when the client offers nothing else** -- what RFC 5246 §7.4.1.4.1
  allows and OpenSSL does by default -- the SHA-1 signature is listed but **does not score**,
  and the finding `signature-sha1-on-request` comes out (low, no cap): it accepts to sign with
  SHA-1 if the client offers only SHA-1; a modern client never asks for it, but removing it
  closes the door to collision attacks on the transcript (SLOTH). A report of an earlier
  version, which lacks that answer, still judges the SHA-1 as offered (insecure).
- **A lookup without an answer is never "does not exist".** A TLSA or a CAA that does not
  answer (SERVFAIL, REFUSED, a timeout) gives `DANE-LOOKUP-FAILED` or `CAA-LOOKUP-FAILED` and
  leaves `dane` or `caa` not measured; a TLSA whose DNSSEC could not be validated is
  `DANE-UNVERIFIED`. In none of them is "no DANE" asserted: a profile's TLS signalling is not
  assessed and STARTTLS-STRIPPABLE is only confirmed with the absence of DANE and of MTA-STS in
  `enforce` proven (an `enforce` policy whose certificate was not checked, or whose fetch or
  certificate did not answer, is not that).
  The same at the domain: an SPF `include`/`redirect`, the client provisioning (autoconfig,
  Autodiscover) or the domain checks without an answer are said (`DNS-LOOKUP-FAILED`,
  `PROVISIONING-LOOKUP-FAILED`, `DOMAIN-LOOKUP-FAILED`), the target reads as incomplete (exit 3)
  and its verdict is at best "unknown". The full table of query points is in
  [development](desarrollo.md).
- **The DHE prime** is asked twice, offering the RFC 7919 groups and not: a server that
  negotiates them (GnuTLS) gives ffdhe2048 to a client that offers them and its configured
  prime -- perhaps 1024 bits -- to one that does not, which is the Logjam case. The
  smaller one scores.
- **A probe the network cuts** (no connection, a reset, a deadline, a limiter's 421) is
  **never** read as "not offered": it is run again after a pause (0.5, 1.5 and 3 s; only once
  before the service has answered anything, and not at all after three lost probes in a
  row) and, if it keeps failing, what it measures is **not measured**: the service is
  incomplete (`SCAN-INCOMPLETE`), its verdict at best "unknown" and its grade a ceiling
  (`≤A`). A reset is a cut, repeated or not, except in the
  version and cipher-suite probes: there some stacks refuse by resetting (OpenSSL 1.0.2 resets
  an SSL 2.0 hello it does not speak; Schannel, a disabled version). In those, and for a
  connection the server **closes** in order after the ClientHello without a single byte, the
  case is ambiguous. In the others (curves, signatures, the DHE prime, the certificate, the
  features) every stack refuses with an alert, so a reset leaves the probe unmeasured. After one retry the **control question** is asked, a
  ClientHello the service accepted before: if it answers, the close was its refusal of that
  probe; if not, the probe was lost.
- **The time limits count the waiting for the server**, not the wall clock: each connection
  may wait `max(30, 4 × timeout)` seconds in all, each service `max(600, 100 × timeout)`, and
  the MX lookup, the SRV discovery and the domain checks `max(300, 50 × timeout)` each. The
  tool's own work (the cryptography, a loaded machine) does not spend them; a dripping
  server does.
- **The SASL mechanisms inside TLS** that could not be read are said, with why
  (`handshake`, `refused`, `network`); with `network` the service is also incomplete.

## From many services to a summary

**Per domain.** A domain gathers the services of its MX (on the ports asked for with
`-p`, 25 otherwise) and the ones it advertises through SRV (submission, IMAP, POP3).
Each keeps its own grade. The **domain verdict** (each target's `verdict` in the JSON,
and the "Verdict" line of the text and the HTML) is the **worst** verdict of its services,
in this order from least to most serious: secure, acceptable, unknown, error, weak,
insecure; and a **high or critical** finding of the domain itself (an SPF that lets
anybody send, a broken DNSSEC, client provisioning in the clear…) makes it **insecure**,
for `--fail-on-insecure` too. A domain with no services is "error" when its DNS lookup
failed and "unknown" otherwise (a null MX, for instance, which says the domain takes no
mail).

**A scan's summary** (the one every report opens with, the JSON `summary` and the web
cards):

- **Average score** (`average_score`): the mean of the final scores (already held to
  the ceiling of their grade) of the reachable services that have one, to one decimal. A
  service with no STARTTLS counts as 0; unreachable ones are not in it, but are counted and
  named apart, and neither are **incomplete** ones (`SCAN-INCOMPLETE`: a probe kept failing on
  the network, against a connection limiter for instance): their grade is a ceiling, what the
  measured part earned, and the reports show it as `≤A`.
- **Counts by verdict** (`by_verdict`) and **by grade** (`by_grade`, in the JSON); "need
  action" are the weak, insecure, unknown and errored ones, so the counts add up to every
  service.
- **Worst grade** (the web card and the per-target progress): the lowest on the ladder
  among the reachable services with a grade, F included.
- **Reachable and unreachable**: a service that did not answer has no grade, is counted
  apart and named with the reason; it is never shown as clean. On the command line a scan
  with an unreachable service exits **3** unless a gate (`--fail-on`,
  `--fail-on-insecure`, `--require-profile`, a regression) has already made it **1**.

---

## The strength in bits

Apart from the letter, each service carries its **effective security strength** in bits
(NIST SP 800-57): that of its weakest link among cipher, group, signature and
certificate key, with the band from `security_strength.levels`. **It is not part of the
grade**; standards that set a minimum (`min_security_strength`) use it.

---

## Changing the criterion

All of the above, except the certificate's list of defects and the no-TLS shortcuts,
lives in `scoring` and `categories` in `algorithms.json`:

```json
"categories": {"recommended": {"score": 100}, "acceptable": {"score": 80},
               "weak": {"score": 40}, "insecure": {"score": 0}, ...},
"scoring": {
  "class_weights": {"protocol": 3, "cipher": 3, "certificate": 3, "group": 2, "signature": 1},
  "grades": [{"min": 95, "grade": "A+"}, {"min": 90, "grade": "A"}, {"min": 80, "grade": "B"},
             {"min": 70, "grade": "C"}, {"min": 60, "grade": "D"}, {"min": 50, "grade": "E"},
             {"min": 0, "grade": "F"}],
  "grade_caps": {"any_insecure_offered": "F", "sslv2_supported": "F", "sslv3_supported": "F",
                 "no_tls12_or_higher": "F", "weak_protocol_supported": "C",
                 "certificate_invalid": "F", "self_signed": "C",
                 "any_critical_vulnerability": "F", "any_high_vulnerability": "C"}
}
```

Pass your copy with `--config` (or `MAIL_SERVER_CHECKER_CONFIG`; `--show-policy` says
which one is in use). Changing weights, ladder or caps changes **every** report and is no
longer comparable with an earlier history: if you keep `--history`, start a new series
and note why. `--reanalyse` re-judges saved reports with the new policy without scanning
again, which is how to see the effect before adopting it.
