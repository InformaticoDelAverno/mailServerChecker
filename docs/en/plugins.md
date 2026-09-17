# Detection plugins

Back to the [manual](README.md) · related:
[mail security](seguridad-del-correo.md) · [Español](../es/plugins.md).

Most checks are matched declaratively from the policy (a name, a tag, a
version). What a rule cannot do is **compute** or **correlate**: measure the
days between two dates, cross a transport observation with what the domain
publishes, decide from arithmetic. That is what plugins are for.

## Two guarantees

- **A plugin cannot change the grade.** It receives a `ServerView` of what was
  *observed* in a mail service -- never the score, the grade or the verdict --
  and its result is added to the report *after* the score is computed. That is
  why it is the safe place for whatever must be computed: as an observation it
  cannot cause a false fail.
- **A plugin cannot bring the scan down.** Whatever it raises is caught and
  reported as a finding that names it.

Loading code is loading code: plugin directories are **explicit** (never the
working directory), and one that the group or others can write to is
**rejected** (it stops someone from running code as whoever launched the scan).

## A plugin is a file

```python
ID = "EXAMPLE-1"
NAME = "Something a rule cannot express"
SEVERITY = "high"          # info | low | medium | high | critical
DESCRIPTION = "What is wrong and why it matters."
REMEDIATION = "What to do about it."   # optional
KIND = "vulnerability"     # optional: "vulnerability" (default), "check" or "fleet"
REFERENCES = ["RFC 7672"]                # optional

def check(service):
    # `service` is a read-only ServerView.
    if service.offers_cipher("TLS_RSA_WITH_RC4_128_SHA"):
        return Detected(evidence=["RC4 offered"])
    return None            # None = nothing to report
```

Required fields: `ID`, `NAME`, `SEVERITY`, `DESCRIPTION` and a `check(service)`
function. If the plugin lacks the data to decide, it can return
`Undetermined(needs=[...])` instead of `Detected(...)`, saying what would settle
it (better than a silent false negative).

## What `check(service)` sees

The unit a plugin sees is **one mail service**: a host on a port (an MX on 25, a
submission endpoint on 465…). The `ServerView` exposes **what was observed, and
nothing that was concluded**:

- The service: `service.host`, `service.port`, `service.protocol` (`"smtp"`,
  `"imap"`, `"pop3"`), `service.implicit_tls`, `service.starttls_advertised`,
  `service.address()` (`host:port`).
- The transport: `service.supported_protocols` / `service.supports(id)`,
  `service.offered_ciphers` / `service.offers_cipher(name)`,
  `service.cipher_tags(name)`, `service.key_exchange_groups`,
  `service.signature_algorithms`, `service.certificate()` (the leaf) and
  `service.dane`.
- The **domain policy** it belongs to, read-only: `service.policies`
  (SPF/DKIM/DMARC/MTA-STS/TLS-RPT), `service.dkim_keys()`,
  `service.mx_records`, `service.domain`.
- The assessments: `service.assessment(key)` and `service.assessments`.

There is no score, grade or verdict in there: that boundary is the point. And it
is what makes plugins the place for the **mail-specific** detections, the ones
that cross the two things -- the service's TLS and the domain's policy --
something no data rule, looking at just one table, knows how to do.

## The three types

- `check` (and `vulnerability`) look at **one** service: they receive the
  `ServerView` above, once per reachable service. It is 90% of the cases. The
  only difference between the two is where the result ends up: `vulnerability`
  in the vulnerabilities list, `check` in the findings. See
  [`plugin-check.md`](plugin-check.md) and
  [`plugin-vulnerability.md`](plugin-vulnerability.md).
- `fleet` looks at **all the services in the scan at once**, just once, for what
  is not a property of a machine but of the set (two MX of a domain sharing a
  certificate, for example). It receives a `FleetView`, not a `ServerView`, and
  is covered separately in [`plugin-fleet.md`](plugin-fleet.md).

## Loading them

```bash
mail-server-checker example.com --plugin-dir ./my-plugins
mail-server-checker --list-plugins        # see the ones that would load, and exit
```

You can also add a directory with the `MAIL_SERVER_CHECKER_PLUGIN_DIR` variable
(colon-separated). The [web interface](README.md) and the MCP run the built-in
ones over the same scan.

## The built-in ones

Three ship, one per type, loaded exactly like a third-party plugin (so they are
also worked examples):

- **Certificate lifetime** (`check`): a leaf valid for more than 398 days (the
  CA/Browser Forum ceiling). It is a plugin because the days between two dates
  have to be **computed**.
- **Strippable STARTTLS** (`vulnerability`): an MX that offers STARTTLS but whose
  domain does not enforce it -- neither MTA-STS in `enforce` nor a
  DNSSEC-validated DANE/TLSA -- is vulnerable to an active attacker removing the
  STARTTLS and forcing cleartext delivery. It **correlates** the transport with
  the policy: the example of why the type exists. See
  [`plugin-vulnerability.md`](plugin-vulnerability.md).
- **Shared certificate** (`fleet`): the same certificate -- and therefore the
  same private key -- presented by more than one service in the scan (typical
  among a domain's MX). See [`plugin-fleet.md`](plugin-fleet.md).
