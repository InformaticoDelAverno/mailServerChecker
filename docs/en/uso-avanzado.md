# Advanced usage

> **Español:** this guide is also available in [Spanish](../es/uso-avanzado.md).

The [manual](README.md) covers basic use: passing domains or `host:port`, choosing
ports and language, and the report formats. This guide gathers the advanced options
— active probing, regression tracking, a custom policy, certificate trust,
concurrency, SNI and external plugins — with a recipe for each.

## Active probing (`--active`)

By default the tool is **passive**: it measures what a server presents without
provoking it. `--active` adds **crafted, potentially disruptive** probes: Heartbleed,
CCS injection, ROBOT, client renegotiation, Logjam (weak DH), certificate revocation
(OCSP/CRL), open relay and user enumeration (`VRFY`/`EXPN`).

Revocation is asked for **every certificate of the chain sent**: the leaf and each
intermediate, of its issuer (the next certificate sent or, when the server does not send the
root, the trust store's), by OCSP or CRL, trying the `http://` URLs in turn. A revoked
intermediate revokes everything it issued (RFC 5280 §6.3): `CERT-REVOKED` and grade F. A
root (self-signed: the subject is the issuer *and* its own key verifies the signature) is not
asked about; a self-issued certificate signed by another key (a CA key rollover) is an
intermediate like any other.

"Not revoked" takes an authentic answer with a status. An OCSP answer without one
(`tryLater`, not authentic, stale, `unknown`) is not one, and the next URL is asked. A CRL is
used only when it is current, complete (not a delta), has no critical extension the tool
cannot process, and its issuing distribution point is the one asked and admits this kind of
certificate (RFC 5280 §5.2, §6.3.3); of an indirect CRL only its own issuer's entries count
(`certificateIssuer`), and a point naming another CRL issuer (`cRLIssuer`) is not followed; the CRLs of the certificate's distribution points must
together cover every revocation reason. At most 4 `http://` URLs of each kind (caIssuers,
OCSP, CRL) are tried per certificate, and the rest are said. A certificate whose status no
source settled gets `CERT-REVOCATION-UNKNOWN`, with why, and `revocation` is not measured (an
incomplete report) -- unless it names only `ldap://` URLs, or trust is not evaluated
(`--no-trust`) and its issuer was not sent; never "good".

```sh
./mail-server-checker mx.example.com:25 --active
```

**Use it only against servers you are authorised to test.** The tool prints a warning
when you turn it on. None of these probes sends a real message: the open-relay probe
goes as far as `RCPT TO` between reserved domains and **never** sends `DATA`.

**Each probe offers what the server accepts.** Heartbleed, CCS injection, renegotiation and
STARTTLS injection greet with the best of TLS 1.0-1.2 the scan measured, the suites and groups
the server accepted and, behind them, everything the tool's client can complete: ECDHE over
X25519, P-256, P-384, P-521 and the Brainpool curves; DHE; static RSA; with AES-GCM,
ChaCha20-Poly1305 or AES-CBC with HMAC, in TLS 1.0, 1.1 or 1.2. A server that accepts only CBC,
or only P-384 and AES-256-GCM (what BSI TR-02102-2 recommends), is probed all the same. If a
probe still does not complete its hello, it is **not tested**, with the reason: the service
detail says so ("Active probes not tested"), every format warns of it (`probes_not_tested` in
JSON and CSV, the `probes-not-tested` notice in SARIF and OpenMetrics), the active probes are
not measured (an incomplete report, exit 3) and no profile passes. It is never taken for "not
vulnerable". A TLS 1.3-only service gets no TLS 1.0-1.2 probe: what they look for does not
exist in TLS 1.3.

ROBOT runs in each of TLS 1.0-1.2 the service accepted a static-RSA suite (`TLS_RSA_WITH_*`)
in, offering those suites, with its records and premaster in that version: an oracle on
AES-CBC-SHA256, on 3DES or on TLS 1.0 only is found. A probe that never put a padding to the
server (another suite or version chosen, no flight, every vector refused with
`protocol_version`) is not tested; a reset after the ClientKeyExchange is an answer (the ROBOT
paper's alert-versus-reset oracle). The full flight is sent (ClientKeyExchange, ChangeCipherSpec
and Finished), not the short one: with the short one a sound server waits for the rest in
silence and every vector costs a `--timeout`. CCS injection does not call a server vulnerable for holding
the connection open after the early ChangeCipherSpec: it sends one more record, which a
vulnerable server cannot decrypt (`bad_record_mac`) and a server that was only waiting refuses;
silence again is "not tested". On an SSL 3.0-only service Heartbleed, CCS, ROBOT and
renegotiation, which do not speak SSL 3.0, are not tested, with the reason `version`.

In TLS 1.3 the probes that complete the handshake (certificate, signatures, OCSP staple,
0-RTT, client certificate, SASL inside TLS) offer X25519, P-256 and P-384; a server that only
takes another measured group (P-521, X448, a Brainpool curve of RFC 8734 or an RFC 7919 group)
is offered that group alone by all of them, so all of that is measured. Every probe, the active ones
too (renegotiation, STARTTLS injection, ROBOT), answers a client certificate request with an
empty Certificate; when the server requires one, the probe is not tested, with the reason
`client-certificate`. DHE parameters that are no group (a generator of 1 or p-1, an even
"prime") are the group `DHE-not-a-group`, insecure. The TLS 1.0-1.2 probes
offer the measured version, suites and groups. None offers ALPN. When a probe does not complete
its handshake, what it measures is not measured and the scan is incomplete, with the true
reason (`unsupported`, `too-long` or `client-certificate` in `unmeasured_causes`). A client
certificate request is answered with an empty Certificate: when the server only asks for one,
0-RTT and the SASL mechanisms inside TLS are read; when it requires one, they are not measured,
with `client-certificate`. The Camellia, ARIA and AES-CCM suites are enumerated after the
catalogue in every TLS 1.0-1.2 version that answers, next to others or alone. Every TLS 1.0-1.2
probe (the DHE group, the cipher preference, the hardening features, the certificate, the active
probes) offers the suites the enumeration accepted first, then the rest it knows; none keeps a
list of its own. When every version refuses every suite, the versions are not measured. The same goes for suites, groups and
signatures, and the inventory gives the reason of each item: the detail says "not measured
(reason)", and in the JSON `supported: false` with `protocols` in
`unmeasured` means "not measured". They never read "none". What is not measured for a reason other than the network (a
handshake the tool's own client does not complete, an answer too long) is said by
`SCAN-INCOMPLETE` with its reason, without advising a longer `--timeout`, and the JSON keeps
it in `unmeasured_causes`.

## Watching for regressions in CI (`--compare`, `--history`, `--fail-on-regression`, `--fail-on-insecure`)

Save a JSON report as a **baseline** and, on each later run, compare against it to see
what changed:

```sh
./mail-server-checker example.com --format json -o base.json      # baseline
./mail-server-checker example.com --compare base.json             # what changed
```

`--history FILE` **accumulates** each run in a JSON-Lines file, silently;
`--history-report` also prints every service's grade trend and how the estate moved.
Each line records whether the scan was partial (`incomplete`, `unmeasured`): its grade is
only a ceiling and is shown as `≤A+`, so going from F to `≤A+` is not an improvement but
"not comparable", counted apart; a ceiling below the grade measured before is a
regression. `--compare` does the same: with either side partial the grade carries `≤`, a
change is only stated when it holds whatever the unmeasured part is, and what a partial
scan does not show is "not seen, but this scan is partial", never "resolved" or "no longer
offered". What was not measured comes from one source for both sides: what each service
could not measure, the active probes not run (no `--active`), trust not evaluated
(`--no-trust` or no store) and the domain policy lookups without answer. So an active-probe
vulnerability neither goes "resolved" because the probes were not run today, nor shows "NEW"
against a baseline that did not run them; but a new vulnerability on something the baseline
did measure is a regression even when that baseline is incomplete elsewhere (say, only in
CAA). `--fail-on-regression` still fires on a regression in what was measured (a new
finding, a ceiling worse than the earlier grade). The reader is tolerant: a damaged line (a scan cut short) or a foreign one is skipped,
and the next run is not glued to it. A reanalysis is not added to the series
(`--reanalyse` with `--history` is refused with exit `2`): it observed nothing new. For a
**CI gate**, combine `--compare` with `--fail-on-regression`: the process exits `1` if
any service or domain got worse —a **new** service with an insecure grade included—, so
the pipeline fails on a regression.

When the report goes to standard output in a format a program reads (`--format json`
without `-o`, say), the comparison and the history go to standard error: the JSON stays
JSON.

```sh
./mail-server-checker example.com --compare base.json --fail-on-regression
```

To let the baseline move on by itself, the same run can write its report over it: the
baseline is read **before** anything is written, so the comparison is with the previous run,
never with itself. And if the baseline was partial, what it did not measure does not show as
"new" now (nor count as a regression): it is "not comparable".

```sh
./mail-server-checker example.com --format json -o base.json --compare base.json --fail-on-regression
```

`--fail-on-insecure` is a **baseline-free** CI gate: the process exits `1` if any
scanned service earns the **INSECURE** verdict, independent of any comparison. Use it to
break the pipeline the moment a service turns insecure, without keeping a `base.json`.

```sh
./mail-server-checker example.com --fail-on-insecure
```

## The expiry calendar (`--expiry-window`)

A finding warns that a certificate has expired, or that it soon will. The question
an administrator actually asks is the other one: **"what expires on me in the next
ninety days?"**. No finding answers it, because a finding belongs to one service and
the answer belongs to the whole run.

So the calendar is a **section of the report**, right under the summary: one list,
ordered by the date, nearest first, with anything **already past its date at the head
and marked `expired`**. Each entry says **what** expires (the certificate, by its
subject), **where** it lives (the domain and the service that presented it) and
**when** it goes (the date), with the days left.

```sh
./mail-server-checker -f inventory.txt                       # the next 90 days
./mail-server-checker -f inventory.txt --expiry-window 30    # only the coming month
./mail-server-checker -f inventory.txt --expiry-window 365   # the whole year
```

Three things worth knowing:

- **The section is always drawn.** When nothing falls inside the window it says so
  ("Nothing expires within the next 90 days"). That sentence is the proof the check
  was made; without it the reader cannot tell a clean estate from a check nobody ran.
- **The chain counts, not only the leaf.** An intermediate that lapses takes the
  service down exactly as the server's own certificate does, and the tool already
  dates it.
- **The days are counted from the instant of the scan**, not from today. That is the
  date the report keeps (and that `--reanalyse` keeps pointing at the **original**
  scan): re-judging a six-month-old report cannot grant a certificate six more months
  of life, and rendering the same report twice gives the same days.

In JSON the same list travels under the **`expiring`** key, over the same window, with
`days` **signed** (negative once expired) and `expired` beside it; CSV and SARIF do not
carry it, being one-row-per-finding formats, and this is not a finding.

```sh
./mail-server-checker -f inventory.txt --format json -o audit
```

## Reanalysing a stored report (`--reanalyse`)

When a CVE lands or a rule changes, the question is whether the estate still
passes — and answering it by re-scanning needs access, permission and a window.
But the JSON report does not only record verdicts: it records the **raw
observations** (the versions and suites each service offered, its certificate, its
DANE and CAA state, and the SPF/DKIM/DMARC/MTA-STS/TLS-RPT the domain published).
Those can be judged again, offline.

```sh
./mail-server-checker example.com --format json -o audit.json   # months ago
./mail-server-checker --reanalyse audit.json                    # today, no network
```

The option is **repeatable** (several reports in one output) and composes with
`--profile`, `--lang`, `--format`, `-o`, `--fail-on`, `--fail-on-insecure` and
`--require-profile`. It is **not combinable** with targets or `--file`: there is no
scan, so a target would be silently ignored — and an ignored target is a service
somebody believes was audited — so it is refused with exit code `2`, saying which
of the two to drop.

The **wizard** (`-w` / `--wizard`) offers it too: its first question is whether the
run scans servers or re-judges saved reports. Pick the second and it asks for the
report files — one per line — and skips everything that only makes sense with a
live connection, so the command it builds is always one this option accepts.

The use worth the most is today's verdict against the recorded one:

```sh
./mail-server-checker --reanalyse audit.json --compare audit.json
```

### The two rules of honesty

**A reanalysed report can never be mistaken for a fresh one.** The human formats
open with a banner that says so, names the source file, and gives **the date of the
original scan**; the JSON carries it under `reanalysed_from` (each source with its
date and schema version) and keeps in `scanned_at` the date the observations were
taken, not today's. An audit dated today over six-month-old observations, unmarked,
is a lie with a report's formatting.

**What cannot be recalculated is declared, not omitted.** If the stored report does
not carry an observation today's judgement needs — because the probe did not run
then, or the schema of the day had no field for it — that judgement appears under
**"Not re-evaluated"**, never as clean. This matters most for anything resting on
signed DNS: if a report did not record whether an answer was authenticated, nothing
here may claim again that it was.

These are always declared, because neither can be done without the network:

| Check (id in JSON) | Why it is not remade |
|---|---|
| zone DNSSEC (`dnssec-zone`) | Whether the zone is signed, and with what, is read live from the delegation. |
| live DNS lookups (`dns-live-lookups`) | Each MX's reverse DNS, its aliasing and the external DMARC report authorisation are answers from live queries. |
| client provisioning (`client-provisioning`) | The SRV/autoconfig/autodiscover endpoints have to be fetched. |
| MTA-STS policy certificate (`mtasts-policy-certificate`) | The certificate serving the MTA-STS policy is not in the report. |
| active probes (`active-probes`) | The `--active` probes send traffic. |
| certification path (`certification-path`) | The certificate chain is not stored, so the path is not rebuilt against today's trust store. |
| plugins (`plugins`) | They are not run offline. |

The report names each check in its language ("active probes", "certification path"…); the id in the table stays in the JSON and the SARIF.

What those checks found at the time is **carried over** rather than vanishing, and
reads in the report's language like any other finding: an identifier the catalogue
knows is said again in that language — title, explanation, fix and evidence lines —
recovering the values inside the recorded sentence (the host, the bits, the address),
so nothing is invented. It works both ways: a report recorded in Spanish reads back
just as well for an English rendering.

Only what this tool has no words for is **quoted** verbatim: a third-party plugin's
finding, whose words belong to that plugin and not to the catalogue. Those come out in
guillemets and marked "quoted from the original scan", so they read as what they are —
a citation — and not as a language leak.

### Schema version

The JSON carries `schema_version` at the root. A document declaring a version this
build does not understand — or a newer one — is refused ("unsupported schema_version 99"),
and so is one **without** the key ("has no schema_version"): every report of this tool
carries it.

A report is read like any input: a field of the wrong type, a required one missing, a port
outside 1-65535 or a number thousands of digits long is refused with exit `2`, after "cannot
read the report to reanalyse X:" and in the `--lang` language (e.g. "the field
'results[0].endpoints[0].port' holds a value of a type that is not expected",
`results[0].endpoints[0].port: port out of range` or "the number is too long"); a JSON that is
not a report of this tool, "does not look like a report of this tool". Only operating-system
text with no translation is quoted, in parentheses.

## A custom policy (`--config`, `--show-policy`)

The grade comes from `data/algorithms.json` (see the [algorithm policy](politica-algoritmos.md)).
With `--config` you can grade against your own copy — to tighten the scale, change
weights or caps, or adapt the classification to your standard — without touching the
bundled one:

```sh
./mail-server-checker example.com --config my-policy.json
```

Without `--config`, the policy is looked for —as in the sibling checkers— in this order,
and the first that exists is used:

1. the file named by the `MAIL_SERVER_CHECKER_CONFIG` variable;
2. `./mail-server-checker.json`, in the working directory;
3. `~/.config/mail-server-checker/algorithms.json`;
4. `/etc/mail-server-checker/algorithms.json`;
5. the copy bundled with the package.

`--export-policy` writes the starting copy and says how to make it the default.
`--show-policy` prints what the policy recognises (categories, weights, grades,
protocols, groups, signatures, tags, caps and vulnerabilities), which file it was read
from and the search order with the chosen one marked, and exits; it honours `--config`
and `--lang`, so it is handy for reviewing a custom policy before using it —or for
seeing why it is not being used. The JSON report records the name, version and file it
was judged with under `policy`.

## Certificate trust (`--ca-bundle`, `--no-trust`)

By default the certificate chain is validated against the **system trust store**. With
`--ca-bundle` you validate it against your own CA bundle (PEM) — handy for an internal
PKI — while `--no-trust` evaluates no trust against any store and only enumerates the
cryptography (the chain cannot be completed via AIA or receive a trust verdict).

A `--ca-bundle` that does not exist, cannot be read or holds no PEM certificate is a usage
error (exit `2`), not an empty store. With no `--ca-bundle` and no system CA store, trust is
not evaluated either, but not in silence: the report carries `trust_evaluated: false`, the
notice "no CA store was found" in every format, and each service with a certificate is not
fully measured (`trust`), so its grade is only a ceiling. Even without a store (and with
`--no-trust`), a signature of the presented chain that does not verify under the next
certificate's key is seen all the same: `CERT-BAD-SIGNATURE` and grade F.

```sh
./mail-server-checker mx.internal.example.com:25 --ca-bundle internal-ca.pem
```

## Concurrency (`--concurrency`)

Each target is independent I/O, so several can be scanned at once. The report order is
preserved; fleet plugins still run once, at the end.

```sh
./mail-server-checker -f domains.txt --concurrency 8
```

## SNI for pinned addresses (`--sni`)

An IP carries no name, so when auditing `192.0.2.10:25` the server does not know which
certificate to serve. `--sni` sends the expected name in the TLS SNI extension so it
presents the right certificate:

```sh
./mail-server-checker 192.0.2.10:25 --sni mx.example.com
```

## Plugins from a directory (`--plugin-dir`)

Beyond the bundled plugins, `--plugin-dir` (repeatable) loads your own detections from
a directory. For safety (like OpenSSH's `StrictModes`), the directory, each plugin and
**every directory above them** up to `/` must be yours or root's and **not writable by
group or others** (a root-owned directory with the sticky bit, like `/tmp`, is fine as a
parent); a symbolic link is judged by its target. The design and the three plugin types are covered in [plugins](plugins.md).

```sh
./mail-server-checker example.com --plugin-dir ./my-plugins
```
