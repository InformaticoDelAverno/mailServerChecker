# Guide to `check` plugins

> Before this, read [`plugins.md`](plugins.md): the metadata, what can be
> returned and the two guarantees (a plugin cannot change the grade, a plugin
> cannot bring the scan down) are common to the three types. · [Español](../es/plugin-check.md).

A `check` looks at **one mail service** and gives an opinion about it. Its result
appears in the report as a finding (`Finding`), next to the ones the core
analysis produces.

```python
KIND = "check"

def check(service):   # `service` is a ServerView
    ...
```

---

## What `service` is

A `ServerView`: **what was observed** in a service (a host on a port), and none
of what was concluded. It has no score, no grade, no verdict, and it never will.
That boundary is the point: as an observation, a plugin cannot cause a false
fail.

Everything below has an answer even if the scan collected little. A service that
negotiated nothing gives empty lists, not an error.

### The service

| | |
|---|---|
| `service.host`, `service.port` | The host and port probed. `service.address()` joins them as `host:port`, exactly as the report prints them. |
| `service.protocol` | `"smtp"`, `"imap"` or `"pop3"`, depending on the port. |
| `service.implicit_tls` | `True` if the port is TLS from the first byte (465/993/995); `False` if it upgrades with STARTTLS. |
| `service.starttls_advertised`, `service.starttls_accepted` | Whether the service advertised and accepted the STARTTLS upgrade. `None` on an implicit-TLS port. |

### The protocols and suites

| | |
|---|---|
| `service.supported_protocols` / `service.supports("tls1_0")` | The accepted versions (`"tls1_0"`…`"tls1_3"`), and whether it accepts a specific one. |
| `service.offered_ciphers` / `service.offers_cipher(name)` | The names of the accepted suites, and whether it offers a specific one. |
| `service.cipher_tags(name)` | The **shape-tags** of a suite, read mechanically from its name: `cbc`, `aead`, `rc4`, `3des`, `des`, `md5`, `sha1`, `null`, `anon`, `export`, and `pfs` or `no-forward-secrecy`. Reasoning by tag instead of by name keeps your plugin working when a suite that does not exist today shows up. |
| `service.key_exchange_groups`, `service.signature_algorithms` | The advertised key-exchange groups and signature algorithms. |

### The certificate and DANE

`service.certificate()` (the same as `service.leaf`) is the leaf certificate, or
`None` if none was collected. **Check for `None` before using the rest.** The
object is a `CertificateInfo` ([`../../mail_server_checker/models.py`](../../mail_server_checker/models.py));
the most-used fields:

| | |
|---|---|
| `leaf.subject`, `leaf.issuer`, `leaf.sans` | The DNs and the alternative names. |
| `leaf.key_type`, `leaf.key_bits`, `leaf.curve` | `"RSA"`/`"EC"`/`"Ed25519"`, the size and the curve. |
| `leaf.not_before`, `leaf.not_after` | Validity, **as Unix time** (`int`) or `None`. The date arithmetic is yours. |
| `leaf.fingerprint_sha256` | The fingerprint, to cite as evidence. |
| `leaf.roca_vulnerable`, `leaf.is_self_signed`, `leaf.is_ca` | Flags on the key and on the certificate's role. |

`service.dane` is the service's `DaneInfo` (the TLSA records, whether the pair
`matches` and whether `dnssec_validated`), or `None`.

### The domain policy

What makes this project special: alongside the transport, the view carries --
read-only -- the policy the domain publishes.

| | |
|---|---|
| `service.policies` | A `DomainPolicies` with `spf`, `dmarc`, `tlsrpt`, `mtasts` and `dkim`, or `None` for a pinned host with no domain. |
| `service.dkim_keys()` | The DKIM keys found (a list, empty if there are none or it was not looked at). |
| `service.mx_records`, `service.domain` | The domain's MX and its name. |

### The assessments

`service.assessment(key)` returns how a class came out against the policy, or
`None` if it was not evaluated. The keys are `"protocol"`, `"cipher"`, `"group"`,
`"signature"` and `"certificate"`. The object (`ClassAssessment`) carries
`worst_category`, `score` and, most useful to a plugin, `preferred`: **the
server's first choice**, which is what a permissive client negotiates.

---

## A complete example

A service can offer a modern AEAD suite and still **prefer** a CBC one. Detecting
that is not "offers CBC" (that is a policy rule): it is correlating what it
prefers with what it has available, which can only be done in code. Note that it
reasons by **tags**, so it will still hold when someone adds a suite that does
not exist today.

```python
"""The service prefers a CBC suite while AEAD ones are available."""

from mail_server_checker.plugins import Detected, ServerView

ID = "prefers-cbc-over-available-aead"
NAME = "The service prefers a CBC suite while it could prefer AEAD"
KIND = "check"
SEVERITY = "low"
DESCRIPTION = (
    "The server's first choice is a CBC-mode suite, even though it also offers "
    "AEAD suites a modern client would prefer."
)
REMEDIATION = (
    "Order the server's suite list to prefer AEAD suites "
    "(GCM or ChaCha20-Poly1305) ahead of the CBC ones."
)


def check(service):
    ciphers = service.assessment("cipher")
    if ciphers is None or not ciphers.preferred:
        return None
    preferred = ciphers.preferred
    if "aead" in service.cipher_tags(preferred):
        return None                    # already prefers an AEAD, nothing to say
    aead = [c for c in service.offered_ciphers if "aead" in service.cipher_tags(c)]
    if not aead:
        return None                    # no better option to offer: not this
    return Detected(evidence=[
        f"preferred: {preferred} [{', '.join(service.cipher_tags(preferred))}]",
        f"AEAD available: {', '.join(sorted(aead))}",
    ])
```

Note the three decisions:

1. **It returns `None` when there is nothing to say**, which is the normal case.
2. **The alternative is checked before reporting**: complaining about a preferred
   CBC suite when there is no AEAD to offer would be noise, and noise gets
   everything else ignored.
3. **The evidence says exactly which suites**, not "prefers CBC".

---

## Always wrap the evidence in `Detected`

The runner understands only four answers ([`../../mail_server_checker/plugins/runner.py`](../../mail_server_checker/plugins/runner.py)):

- `None` or `False` -- nothing to report.
- `Detected(evidence=[...], severity=None, note="")` -- a finding, with its
  evidence. `severity` optionally overrides the plugin's; `note` appends text.
- `Undetermined(needs=[...])` -- it could not decide, and says what would settle it.
- Any other truthy value -- taken as "affected, no evidence".

That last row is the trap: **returning a list of strings attaches no evidence**,
it reads as a bare `True`. If you want the evidence lines in the report, they go
inside `Detected(evidence=[...])`. And one file produces **one** finding with the
plugin's `ID`; there is no way to emit several with distinct ids from the same
file.

---

## When **not** to write a `check`

- **If the check is "this suite or this version is bad"**: that is a declarative
  policy rule (`data/algorithms.json`), not code -- a name, a tag, a version
  window -- and someone who does not program can add it.
- **If it is just reading a field and comparing it to a fixed value**: that
  almost always fits as a rule too. Write a plugin when something has to be
  **computed**: date arithmetic, correlating the transport with the policy,
  parsing bytes.
