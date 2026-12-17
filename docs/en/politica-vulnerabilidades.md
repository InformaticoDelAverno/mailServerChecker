# Policy manual — vulnerabilities

Back to the [manual](README.md) · related:
[algorithms](politica-algoritmos.md) ·
[how the grade is computed](como-se-calcula-la-nota.md) ·
[Español](../es/politica-vulnerabilidades.md).

A known vulnerability is written entirely as data in the `vulnerabilities` list
of [`algorithms.json`](../../mail_server_checker/data/algorithms.json). No
programming is needed:
[`vulnerabilities.py`](../../mail_server_checker/vulnerabilities.py) only
evaluates the tree of conditions already in the file. Everything detectable
**from what a service offers on the wire** goes there and, through version rules,
what follows **from the product and version the greeting announces**.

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
| `references` | yes in practice | **Without a reference it is an opinion.** In a version rule, the official advisory the range comes from. |
| `affects` | no | `server` (the default), `client` or `local`: whom the vulnerability is about. Only `server` can weigh on the grade; the other two are listed with a caveat beside them. Validated on load. |
| `detection` | **yes** | The condition. Everything else in this manual. |

---

## The detection grammar

A condition is an object with **exactly one** key. There are four conditions that
look at something (`protocol`, `cipher_tag`, `version`, `needs_config`) and three
that combine others (`all`, `any`, `not`).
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

### `version` — the greeting announces an affected version

```json
"detection": { "version": {
  "product": "Cyrus IMAP",
  "affected": [ {"introduced": "0", "fixed": "3.8.3"} ],
  "distributions": { "debian11": null, "debian12": "3.6.1-4+deb12u4" }
} }
```

It looks at the product and version the greeting states
([`parse_greeting`](../../mail_server_checker/software.py) recognises Exim, Postfix,
Sendmail and Cyrus IMAP when the greeting carries a number). `affected` is a list of
`[introduced, fixed)` windows of **upstream** versions, compared numerically (`4.100`
is newer than `4.99`); `fixed` is the first fixed version according to the official
advisory. `distributions` is optional: for each Debian release (`debian12`), the first
fixed **package** version according to the distribution's security tracker, or `null`
when the distribution declined to fix it.

A version inside the window is **not** enough to say "affected": distributions
backport fixes without changing the upstream number. So:

- if the greeting carries no package revision (`+deb12u2`…), the match is
  **undetermined** (it needs `package_revision`);
- if it carries one but that release is not in `distributions`, it is undetermined
  (it needs `distribution_data`);
- only when it carries one and the table says that revision is older than the fixed
  one (or that there is no fix) is the vulnerability **established**.

Exim never puts the package revision in its greeting (even when it says `Debian` or
`Ubuntu`), so every Exim rule comes out undetermined and none carries a distribution
table: there is nothing in the greeting to compare one with.

### `needs_config` — a precondition only the configuration shows

```json
"detection": { "all": [
  { "version": { "product": "Exim", "affected": [ {"introduced": "4.88", "fixed": "4.99.4"} ] } },
  { "needs_config": "SUPPORT_PROXY with a non-empty hosts_proxy" }
] }
```

A build or configuration option a network scan cannot read. The text is for the
reader; the condition never matches, and when the conditions before it in an `all`
did match, it turns the match **undetermined** (it needs `server_config`). If the
greeting already left the rule undetermined on the version, that is what is said; the
configuration precondition stays written in the entry's description.

### Undetermined is neither "affected" nor "not affected"

An undetermined match is listed at informational severity, says what its severity
would be if it applied and what is missing to decide, and **does not count against
the grade**. Leaving it out would read as "checked, and fine"; counting it would be a
guess.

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

## The entries it ships

`--list-vulnerabilities` lists the entries of the policy in use, the ones only the
`--active` probes confirm, and the built-in plugins' ones.

### Observed on the wire

These are detected **by looking at what the service actually offers**: the set of
supported protocols and the tags of every offered suite. There is no margin of error
and no backport caveat.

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

### By the greeting's version

Each range is copied from the official advisory the row links to (for Exim, exim.org's
and the release notes on code.exim.org; for Sendmail and Cyrus IMAP, the Debian
security tracker, which also gives the distribution table). When the advisory gives no
severity, the table's is the tool's, from the impact the advisory describes.
`tests/test_exim_advisories.py` (in the repository) pins every Exim
range, its source and its configuration precondition.

| id | Product | Affected range `[introduced, fixed)` | Depends on | About | Severity | Distribution table | Advisory |
|---|---|---|---|---|---|---|---|
| `CVE-2019-15846` | Exim | `[0, 4.92.2)` | — | server | critical | — | [notice](https://www.exim.org/static/doc/security/CVE-2019-15846.txt) |
| `CVE-2019-16928` | Exim | `[4.92, 4.92.3)` | — | server | critical | — | [notice](https://www.exim.org/static/doc/security/CVE-2019-16928.txt) |
| `CVE-2019-13917` | Exim | `[4.85, 4.92.1)` | `${sort }` applied to attacker-controlled values | server | high | — | [notice](https://www.exim.org/static/doc/security/CVE-2019-13917.txt) |
| `CVE-2021-38371` | Exim | `[0, 4.95)` | — | client | medium | — | [notice](https://www.exim.org/static/doc/security/CVE-2021-38371.txt) |
| `CVE-2025-30232` | Exim | `[4.96, 4.98.2)` | — | local | high | — | [notice](https://www.exim.org/static/doc/security/CVE-2025-30232.txt) |
| `CVE-2026-48840` | Exim | `[4.88, 4.99.4)` | `SUPPORT_PROXY` with a non-empty `hosts_proxy` | server | medium | — | [notice](https://www.exim.org/static/doc/security/EXIM-Security-2026-05-19.1.txt) |
| `CVE-2019-10149` | Exim | `[4.87, 4.92)` | — | server | critical | — | [notice](https://www.exim.org/static/doc/security/CVE-2019-10149.txt) |
| `CVE-2020-28017` | Exim | `[0, 4.94.2)` | — | server | high | — | [notice](https://www.exim.org/static/doc/security/CVE-2020-qualys/CVE-2020-28017-RCPTL.txt) |
| `CVE-2020-28020` | Exim | `[0, 4.92)` | — | server | critical | — | [notice](https://www.exim.org/static/doc/security/CVE-2020-qualys/CVE-2020-28020-HSIZE.txt) |
| `CVE-2020-28018` | Exim | `[4.90, 4.94.2)` | built with OpenSSL (not GnuTLS); 4.94 and 4.94.1 only without `X_PIPE_CONNECT` | server | critical | — | [notice](https://www.exim.org/static/doc/security/CVE-2020-qualys/CVE-2020-28018-OCORK.txt) |
| `CVE-2020-28021` | Exim | `[0, 4.94.2)` | — | server | high | — | [notice](https://www.exim.org/static/doc/security/CVE-2020-qualys/CVE-2020-28021-MAUTH.txt) |
| `CVE-2020-28022` | Exim | `[4.89, 4.94.2)` | — | server | high | — | [notice](https://www.exim.org/static/doc/security/CVE-2020-qualys/CVE-2020-28022-EXOPT.txt) |
| `CVE-2020-28023` | Exim | `[4.88, 4.94.2)` | — | server | medium | — | [notice](https://www.exim.org/static/doc/security/CVE-2020-qualys/CVE-2020-28023-SCHAD.txt) |
| `CVE-2020-28019` | Exim | `[4.88, 4.94.2)` | — | server | medium | — | [notice](https://www.exim.org/static/doc/security/CVE-2020-qualys/CVE-2020-28019-BDATA.txt) |
| `CVE-2020-28024` | Exim | `[0, 4.94.2)` | TLS-on-connect or `X_PIPE_CONNECT` enabled | server | high | — | [notice](https://www.exim.org/static/doc/security/CVE-2020-qualys/CVE-2020-28024-UNGET.txt) |
| `CVE-2020-28025` | Exim | `[4.70, 4.94.2)` | `acl_smtp_dkim` set | server | medium | — | [notice](https://www.exim.org/static/doc/security/CVE-2020-qualys/CVE-2020-28025-BHASH.txt) |
| `CVE-2020-28026` | Exim | `[0, 4.94.2)` | DSN enabled | server | high | — | [notice](https://www.exim.org/static/doc/security/CVE-2020-qualys/CVE-2020-28026-FGETS.txt) |
| `CVE-2023-42115` | Exim | `[0, 4.96.1)` | EXTERNAL authentication offered | server | critical | — | [notice](https://www.exim.org/static/doc/security/CVE-2023-zdi.txt) |
| `CVE-2023-42116` | Exim | `[0, 4.96.1)` | SPA (NTLM) authentication in use | server | high | — | [notice](https://www.exim.org/static/doc/security/CVE-2023-zdi.txt) |
| `CVE-2023-42114` | Exim | `[0, 4.96.1)` | SPA (NTLM) authentication in use | server | low | — | [notice](https://www.exim.org/static/doc/security/CVE-2023-zdi.txt) |
| `CVE-2023-42117` | Exim | `[0, 4.96.2)` | proxy protocol from an untrusted proxy (`hosts_proxy`) | server | high | — | [notice](https://www.exim.org/static/doc/security/CVE-2023-zdi.txt) |
| `CVE-2023-42119` | Exim | `[0, 4.96.2)` | dnsdb lookups through a resolver that does not validate | server | low | — | [notice](https://www.exim.org/static/doc/security/CVE-2023-zdi.txt) |
| `CVE-2025-26794` | Exim | `[4.98, 4.98.1)` | `_USE_SQLITE_` hints database and ETRN accepted | server | high | — | [notice](https://www.exim.org/static/doc/security/CVE-2025-26794.txt) |
| `CVE-2025-67896` | Exim | `[4.99, 4.99.1)` | a vulnerable configuration the advisory does not name | server | high | — | [notice](https://www.exim.org/static/doc/security/EXIM-Security-2025-12-09.1/oss-security.txt) |
| `CVE-2026-45185` | Exim | `[4.97, 4.99.3)` | built with GnuTLS (USE_GNUTLS=yes) | server | critical | — | [notice](https://www.exim.org/static/doc/security/CVE-2026-45185/EXIM-Security-2026-05-01.1.txt) |
| `EXIM-Security-2026-09-12.1` | Exim | `[4.83, 4.100.1)` | proxy protocol built and configured (`hosts_proxy`) | server | high | — | [notice](https://www.exim.org/static/doc/security/EXIM-Security-2026-09-12.1/EXIM-Security-2026-09-12.1.txt) |
| `EXIM-Security-2026-09-12.2` | Exim | `[4.83, 4.100.1)` | proxy protocol built and configured (`hosts_proxy`) | server | high | — | [notice](https://www.exim.org/static/doc/security/EXIM-Security-2026-09-12.2/EXIM-Security-2026-09-12.2.txt) |
| `EXIM-Security-2026-09-12.3` | Exim | `[4.98, 4.100.1)` | GnuTLS build, TLS-on-connect and `tls_early_banner_hosts` set | server | low | — | [notice](https://www.exim.org/static/doc/security/EXIM-Security-2026-09-12.3/EXIM-Security-2026-09-12.3.txt) |
| `EXIM-Security-2026-09-12.4` | Exim | `[0, 4.100.1)` | an ACL that rejects messages in the data phase | server | medium | — | [notice](https://www.exim.org/static/doc/security/EXIM-Security-2026-09-12.4/EXIM-Security-2026-09-12.4.txt) |
| `EXIM-Security-2026-11-19.1` | Exim | `[4.100, 4.100.2)` | — | server | high | — | [notice](https://www.exim.org/static/doc/security/EXIM-Security-2026-11-19.1/EXIM-Security-2026-11-19.1.txt) |
| `CVE-2016-9963` | Exim | `[4.69, 4.87.1)` | DKIM signing with PRDR or LMTP | client | medium | — | [notice](https://www.exim.org/static/doc/security/CVE-2016-9963.txt) |
| `CVE-2023-51765` | Sendmail | `[0, 8.18)` | — | server | medium | debian11, debian12 | [notice](https://security-tracker.debian.org/tracker/CVE-2023-51765) |
| `CVE-2024-34055` | Cyrus IMAP | `[0, 3.8.3)` | — | server | medium | debian11, debian12 | [notice](https://security-tracker.debian.org/tracker/CVE-2024-34055) |
| `CVE-2021-33582` | Cyrus IMAP | `[0, 3.0.16)`, `[3.1, 3.2.8)`, `[3.3, 3.4.2)` | — | server | medium | debian10, debian11 | [notice](https://security-tracker.debian.org/tracker/CVE-2021-33582) |

> **The version coverage is this list, not every published vulnerability.** A version
> that matches no row is not thereby known to be safe. `--list-vulnerabilities` says so
> too, and so does the technical detail of every service whose greeting announces a
> version.

### What is not there, and why

The rule is not to add a range that could not be checked against the official
advisory. exim.org's advisories were reviewed (November 2026) and these stay out:

- **Exim's local-only vulnerabilities**: the eleven local ones of 21Nails
  (CVE-2020-28007 to 28016 and CVE-2021-27216), CVE-2016-1531,
  EXIM-Security-2026-06-22.1 and EXIM-Security-2026-06-22.3. They need an account on
  the host; a scan does not see them and they would not weigh on the grade.
  (CVE-2025-30232 is there, marked `local`, because it already was.)
- **CVE-2018-6789**: exim.org's advisory gives neither affected nor fixed versions.
- **CVE-2026-40684, 40685, 40686 and 40687**: fixed in 4.99.2, but the advisory does
  not say since which version they exist.
- **CVE-2023-42118**: it is in libspf2, not in Exim; Exim published no fixed version.
- **Exim back-ports per distribution**: Exim's greeting carries no package revision,
  so a table would have nothing to be compared with.

For ZDI's 2023 CVEs (CVE-2023-42114 to 42119) the advisory gives the fixed version
but not the first affected one: the range starts at `0`, and the description says so.

### What is detected here and what is detected elsewhere

This list covers what is visible **negotiating the service's TLS** and what its
greeting says. Other things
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
weighs —there are no per-CVE modifiers or special caps—, and all of them sit
alongside the certificate and domain-policy findings in the same report. A
version-based match also carries `version_based`, and an undetermined one
`undetermined` and what is missing (`needs`).

Only the vulnerabilities **established against this service** (`affects: server` and
not undetermined) move the grade, by severity and never by name: a critical one caps
it at F (`any_critical_vulnerability`) and a high one at C (`any_high_vulnerability`).
Client-side, local and undetermined ones are listed and cap nothing. The ceiling is
also set by the algorithm classes and the named caps (`any_insecure_offered`,
`sslv2_supported`, `sslv3_supported`, `weak_protocol_supported`…). See
[`politica-algoritmos.md`](politica-algoritmos.md).

---

## Writing a new one, step by step

1. **Find the reference first.** The CVE, the advisory, the commit. If you
   cannot find it, do not write it.
2. **Decide what actually detects it.** Is it a supported protocol version? Is it
   a tag of an offered suite? Is it the product version the greeting announces?
   Write the narrowest condition that is correct. If it is by version, copy the range
   from the official advisory (without one, do not write it), add `needs_config` for
   every configuration precondition the advisory states, `affects` if it is not about
   the server, and `distributions` only with data from the distribution's tracker.
3. **Prefer `cipher_tag` over names.** If the tag you need does not exist yet,
   it is added in
   [`cipher_suite_tags`](../../mail_server_checker/tls/constants.py), not in
   this list: that way classification and detection share the same truth.
4. **Write `remediation` as an order.** "Disable 3DES suites", not "consider
   reviewing".
5. **Test it both ways**: that it fires on a service with the defect (the lab's
   weak posture is good for this) and that it does **not** fire on a modern one; for
   a version rule, a version inside the range, the first fixed one and the one before
   the first affected.
6. **Add its translation** in
   [`algorithms.es.json`](../../mail_server_checker/data/i18n/algorithms.es.json) and
   its row in this manual (es and en).

---

## The three mistakes people make

**Detecting by name what should be detected by property.** If you write out the
list of the CBC suites you know today, your rule ages. Use `cipher_tag`.

**Putting here what the service does not show.** This grammar sees the protocol,
the offered suites and the greeting. A certificate or domain-policy finding goes in
its layer, not in a `cipher_tag`. And a version rule no advisory backs is an opinion
with a number.

**Forgetting the remediation.** A report with many findings and no instructions
changes nothing on any server.
