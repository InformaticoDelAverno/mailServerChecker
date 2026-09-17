# Policy manual — vulnerabilities

Back to the [manual](README.md) · related:
[algorithms](politica-algoritmos.md) ·
[how the grade is computed](como-se-calcula-la-nota.md) ·
[Español](../es/politica-vulnerabilidades.md).

A known vulnerability is written entirely as data in the `vulnerabilities` list
of [`algorithms.json`](../../mail_server_checker/data/algorithms.json). No
programming is needed:
[`vulnerabilities.py`](../../mail_server_checker/vulnerabilities.py) only
evaluates the tree of conditions already in the file. That is why it is the
place for everything detectable **from what a service offers on the wire**.

---

## The shape of an entry

```json
{
  "id": "SWEET32",
  "name": "Sweet32 (64-bit block cipher)",
  "severity": "medium",
  "description": "What happens and why it matters, for somebody meeting it cold.",
  "remediation": "Exactly what to do. An order, not advice.",
  "references": ["CVE-2016-2183"],
  "detection": { "cipher_tag": "3des" }
}
```

| Field | Required | Notes |
|---|---|---|
| `id` | **yes** | The stable report title and the translation key. |
| `name` | **yes** | Readable name. |
| `severity` | **yes** | `critical`, `high`, `medium`, `low`, `info`. Validated on load. |
| `description` | yes in practice | Write it for the person who reads it at two in the morning. |
| `remediation` | yes in practice | Without it, this is a complaint. |
| `references` | yes in practice | **Without a reference it is an opinion.** |
| `detection` | **yes** | The condition. Everything else in this manual. |

---

## The detection grammar

A condition is an object with **exactly one** key. There are two conditions that
look at something and three that combine others.
[`_validate_detection`](../../mail_server_checker/policy.py) walks the tree **on
load**: a node with zero or two keys, or a badly written combination, gives an
error with the vulnerability's id instead of a rule that never matches and nobody
notices.

### `protocol` — a version is supported

```json
"detection": { "protocol": "ssl2" }
```

Matches if the service **supports** that version. The identifier is the same as
in the `protocols` class (`ssl2`, `ssl3`, `tls1_0`, `tls1_1`, `tls1_2`,
`tls1_3`). This is how DROWN (`ssl2`) and POODLE (`ssl3`) are detected: the
presence of a broken version is the vulnerability, and no suite configuration
fixes it.

### `cipher_tag` — an offered suite carries a tag

```json
"detection": { "cipher_tag": "3des" }
```

Matches if **any** of the suites the service offers carries that shape-tag. The
tags are the same ones that classify the suites, derived from the name by
[`cipher_suite_tags`](../../mail_server_checker/tls/constants.py) —see
[`politica-algoritmos.md`](politica-algoritmos.md).

> **Detecting by tag is what keeps the rule from ageing.** `{"cipher_tag":
> "cbc"}` still holds when a CBC suite that does not exist today appears; a list
> of names does not. It is also what leaves the evidence ready: the report names
> the concrete suites that fired the finding.

### `all`, `any`, `not` — for combining

```json
"detection": {
  "all": [
    { "any": [ {"protocol": "tls1_0"}, {"protocol": "tls1_1"} ] },
    { "cipher_tag": "cbc" }
  ]
}
```

That is the real BEAST: an old version (**TLS 1.0 or 1.1**) **and** a CBC suite.
`all` matches if every branch matches; `any`, if any does; `not`, if its branch
does not. They nest without limit. The evidence of an `all`/`any` is the union
of what matched below.

---

## Everything is observed on the wire

The ten entries are detected in a single way: **by looking at what the service
actually offers**. There is no by-product-version detection and no inference
from a banner, so there is no margin of error and no backport warning to give.
[`evaluate`](../../mail_server_checker/vulnerabilities.py) builds the set of
supported protocols and the tags of every offered suite, and evaluates each tree
against them.

| id | Detection |
|---|---|
| `CVE-2016-0800` — DROWN | `protocol: ssl2` |
| `CVE-2014-3566` — POODLE | `protocol: ssl3` |
| `SWEET32` — 64-bit block | `cipher_tag: 3des` |
| `RC4` — keystream bias | `cipher_tag: rc4` |
| `FREAK-LOGJAM` — export grade | `cipher_tag: export` |
| `NULL-CIPHER` — no encryption | `cipher_tag: null` |
| `ANON-CIPHER` — no authentication | `cipher_tag: anon` |
| `DES` — single DES | `cipher_tag: des` |
| `CVE-2011-3389` — BEAST | `all[ any[tls1_0, tls1_1], cbc ]` |
| `NO-FORWARD-SECRECY` — no PFS | `cipher_tag: no-forward-secrecy` |

It is exactly the same catalogue that the lab's **weak** posture exhibits (a
STARTTLS that readmits TLS 1.0/1.1 and anonymous ciphers): it fires
`ANON-CIPHER`, `BEAST` and `NO-FORWARD-SECRECY` at once, and that is why it
serves as a reproducible test.

### What is detected here and what is detected elsewhere

This list covers what is visible **negotiating the service's TLS**. Other things
that appear in the report are not entries in this list, on purpose:

- The **transport findings** —no STARTTLS, an expired or self-signed
  certificate, a chain that does not reach a trusted root— are produced by the
  analysis of the certificate and the dialogue, not by this grammar. They are
  explained in [how the grade is computed](como-se-calcula-la-nota.md).
- The **domain-policy findings** —SPF `~all`, DMARC `p=none`, no MTA-STS, no
  TLS-RPT, DKIM absent or weak— live in the DNS/policy layer, not in a service's
  TLS. They are explained in [mail security](seguridad-del-correo.md).

> **Not looking is not the same as looking and finding nothing.** Each tree is
> evaluated against what the service actually offered; a version or a tag that
> does not appear simply does not match, and the report only asserts what was
> observed. Reporting a service as unaffected by something nobody checked is the
> one failure mode this module cannot have.

---

## From detection to report

When a tree matches, [`evaluate`](../../mail_server_checker/vulnerabilities.py)
produces a `VulnerabilityMatch` with the id, name, severity, description,
remediation, references and the **evidence**: the sorted list of the concrete
protocols and suites that fired the rule. The severity is what a vulnerability
weighs —there are no per-CVE modifiers or special caps—, and the ten sit
alongside the certificate and domain-policy findings in the same report.

The grade is **not** moved directly by these entries: the ceiling is set by the
algorithm classes and the named caps (`any_insecure_offered`, `sslv2_supported`,
`sslv3_supported`, `weak_protocol_supported`…), which in practice cover the same
ground —an RC4 suite is `insecure` and fires the RC4 CVE at once—. See
[`politica-algoritmos.md`](politica-algoritmos.md).

---

## Writing a new one, step by step

1. **Find the reference first.** The CVE, the advisory, the commit. If you
   cannot find it, do not write it.
2. **Decide what actually detects it, and that it is observable on the wire.**
   Is it a supported version? Is it a tag of an offered suite? Both? Write the
   narrowest condition that is correct.
3. **Prefer `cipher_tag` over names.** If the tag you need does not exist yet,
   it is added in
   [`cipher_suite_tags`](../../mail_server_checker/tls/constants.py), not in
   this list: that way classification and detection share the same truth.
4. **Write `remediation` as an order.** "Disable 3DES suites", not "consider
   reviewing".
5. **Test it both ways**: that it fires on a service with the defect (the lab's
   weak posture is good for this) and that it does **not** fire on a modern one.

---

## The three mistakes people make

**Detecting by name what should be detected by property.** If you write out the
list of the CBC suites you know today, your rule ages. Use `cipher_tag`.

**Putting here what is not visible while negotiating.** This grammar only sees
the protocol and the offered suites. A certificate or domain-policy finding goes
in its layer, not in a `cipher_tag`.

**Forgetting the remediation.** A report with ten findings and no instructions
changes nothing on any server.
