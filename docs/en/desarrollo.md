# Development

> **Español:** this guide is also available in [Spanish](../es/desarrollo.md).

How the tool is built inside, and what is asked of any change. mailServerChecker
holds itself to a strict quality bar: 100% coverage, zero runtime dependencies
and static analysis with no exceptions.

## The principles

- **Zero runtime dependencies.** Only the Python standard library. There is no
  `import ssl`, no external DNS client, no crypto library: the TLS engine, the DNS
  resolver with DNSSEC validation and the cryptographic primitives are all
  hand-rolled. The only dev dependency is `coverage`.
- **Python 3.9 onward.** The code is written for 3.9; CI runs the suite on a real
  3.9.
- **Hard gates, not advice.** `ruff` and `mypy` (strict) at **zero** warnings, and
  **100% coverage** of statements *and* branches, with no exclusions. These are not
  goals: a change that breaks them does not land.

## The package map

`mail_server_checker/` splits into two halves:

**The crypto/TLS engine**: the primitives in `crypto/`, the TLS engine in `tls/` (wire codec, probe,
enumeration of versions/suites/groups/signatures, the 1.2 and 1.3 handshakes,
feature and active-vulnerability detection), the certificate analysis in `pki/`
(X.509, chain, trust, CT, OCSP, CRL, ROCA), and `resolver.py` + `dnssec.py`
(iterative resolution and DNSSEC validation up to the IANA root anchor).

**The mail-specific layer**: the per-protocol STARTTLS dialogue (`smtp.py`,
`imap.py`, `pop3.py`, over `starttls.py`), the mail DNS client (`dns.py`: MX, TXT,
TLSA and the DANE evaluation), the five policies (`spf.py`, `dkim.py`, `dmarc.py`,
`mtasts.py`, `tlsrpt.py`), the orchestrator (`scanner.py`), and the grade
(`policy.py` over `data/algorithms.json`, `assessment.py`, `strength.py`,
`vulnerabilities.py`). On top, three interfaces (`cli.py`, `mcp/`, `web/`) and the
report formats (`reporting/`).

**The `connect` seam.** So that the engine's same TLS enumeration works over both
implicit TLS and a STARTTLS upgrade, the probe accepts an optional `connect`
parameter — a connection opener — that defaults to a direct connection, and that
the mail transport layer fills in with one that drives the STARTTLS dialogue and
returns the already-primed socket.

## Running the tests

Standard library only:

```sh
python -m unittest discover -s tests -t .
```

With branch coverage (the gate):

```sh
make coverage-unit                 # must read 100%
```

That is exactly what the CI's `coverage:unit` job measures, on every push: the
figure for the **unit tests alone**, with no lab. The combined figure (unit +
lab) is what `make ci-lab` measures, and it is not the same promise: the lab can
reach a path the unit suite has stopped reaching, and then the combined figure
stays at 100 while the unit one falls.

In CI the lab is split: `lab:base` (the base lab's postures and DNS) and `lab:catalogo`, one
job per group of the **catalogue** of real servers (`lab/CATALOGO.md`: Postfix, Exim, Dovecot,
OpenSMTPD, Sendmail, Cyrus, Courier, maddy, Stalwart and Apache James in many versions, and
domains with real DNSSEC). Each one measures and fails on a wrong verdict; `coverage:lab`
then merges every job's coverage and holds the two gates (the per-module e2e floor and the
combined 100%). Run one group locally with `make lab-catalogo GRUPO=exim`.

The suite carries **meta-suites** that watch themselves: `test_documentation`
(every directory with a versioned file has a README naming it, and no broken
links), `test_portability` (every `.py` parses and every module imports),
`test_packaging` (the version is declared once), `test_release` (`make dist`
produces a sound public tree) and `test_coverage_gates` (that `.coveragerc` has not
been loosened and that no test is shadowed by another of the same name).

### The policy corpus: a gate over `data/algorithms.json`

`data/algorithms.json` is the tool's opinion in a file, and until now nothing held
it to its consequences: change one category, one weight or one grade threshold and
dozens of verdicts move without a single test going red. The **policy corpus**
closes that gap.

`tests/policy-corpus/*.json` are committed **stored reports**, each a different
posture (a sound domain, one with a loose published policy, one whose transport is
the problem, a host that answered nothing, and one written to an older schema). The
gate **reanalyses** them with the bundled policy — offline and deterministically —
and compares the result, case by case, against `tests/policy-corpus/expected.json`,
which records per file, per domain and per service the grade, the verdict, the
ordered finding identifiers, and the checks the reanalysis declared it **could
not** make.

```sh
python3 tools/policy_corpus.py            # check; fails naming what moved
python3 tools/policy_corpus.py --update   # re-record (with a reason in the commit)
```

A failure says **which verdict moved and in which case**, because the only question
it asks is "did you mean this?"; answering it should not need an investigation.
`tests/test_policy_corpus.py` runs the same thing in the suite, calling the tool
rather than re-implementing it. The corpus reports are the gate's **input** and it
never rewrites them: a gate that regenerates what it measures against measures
nothing.

## What could not be learnt is never "does not exist"

Every DNS, HTTP or TLS query whose result feeds a finding, a profile, the verdict, the
comparison or the formats tells two things apart: **"does not exist", proven** (NXDOMAIN, an
empty NOERROR, a refused connection, a TLS alert, an HTTP status) and **"could not be learnt"**
(SERVFAIL, REFUSED, a timeout, a cut, a server that accepts and stays silent). The second is
never read as absence: what depended on that query is **not evaluated**, with the reason, the
target or the service reads as incomplete (exit 3) and every format says so. The table walks
every such point; `tests/test_query_points.py` checks it against the actual calls, so a new point
without its row breaks continuous integration. The test finds the queries by itself, with no
hand-written list (the MTA-STS certificate retrieval escaped one, R5-01 of mail-BC), walking the
package's syntax tree:

- **Network functions**: those that reach the openers of `budget` (`connect`, `stream`,
  `datagram`, `resolve`, `open_connection`) or a `socket` call that opens a connection,
  directly or through any chain of calls.
- **Probes**: those marked `@budget.probe`, and the network functions that reach the network
  only through them. Called while a service is scanned (what `scanner.scan_endpoint` reaches),
  they need no row: they run under `budget.measure`, what keeps failing on the network after
  its retries is recorded as not measured by phase (`unmeasured`), a time limit or a
  cancellation that cuts a wait is a cut and not the server's silence, and
  `budget.mark`/`budget.lost_since` keep an active probe whose measure was lost from confirming
  anything. Called from elsewhere (a domain check), they are a query point like any other.
- **Query points**: every call to a network function that is not a probe, defined in another
  module that opens the network itself (the DNS, DNSSEC and HTTP clients, the TLS and SMTP
  layers...); and every call to a probe from outside the service scan and those modules. Calls
  inside one module are its plumbing: the row is the call from outside.

| Query point | What it asks | "Does not exist", proven | "Could not be learnt" |
|---|---|---|---|
| `autoconfig.py:cleartext_provisioning → http_request` | plain-HTTP GET of the config | refused connection, a 404 or a body that is not autoconfig | timeout, cut or unreadable answer (`webclient.undetermined`): PROVISIONING-LOOKUP-FAILED |
| `autoconfig.py:cleartext_provisioning → query_a` | A of autoconfig.<domain> | NXDOMAIN or no A: no autoconfig | PROVISIONING-LOOKUP-FAILED |
| `autodiscover.py:http_redirect_method → query_a` | A of autodiscover.<domain> | NXDOMAIN or no A | PROVISIONING-LOOKUP-FAILED |
| `bimi.py:evaluate → query_txt` | TXT default._bimi | NXDOMAIN or no BIMI record | `BimiPolicy.error`: DNS-LOOKUP-FAILED |
| `dkim.py:evaluate → query_txt` | TXT of each selector | no selector publishes a key: DKIM-NONE | `dkim_error`: DNS-LOOKUP-FAILED, no DKIM-NONE |
| `dmarc.py:_lookup → query_txt` | TXT _dmarc (and the parent domain's) | no record: DMARC-MISSING | `DmarcPolicy.error`: DNS-LOOKUP-FAILED, profile not assessed |
| `dns.py:_authenticated_fetch → fetch_with_fallback` | DNSKEY/DS of the DNSSEC chain, through the `--dns-server` servers and, when they do not answer, iterating from the root | — (transport only: every signature is verified against the root key) | no answer: the chain is INDETERMINATE and each caller says so (not measured, never "unsigned") |
| `dns.py:_authenticated_fetch → iterative_fetch` | DNSKEY/DS of the DNSSEC chain, iterating from the root (without `--dns-server`) | — (transport) | no answer: INDETERMINATE, as above |
| `dns.py:_authenticated_fetch → live_fetch` | DNSKEY/DS of the DNSSEC chain through the configured resolvers | — (transport) | no answer: INDETERMINATE, as above |
| `dns.py:check_caa → validation_status` | DNSSEC of the CAA | broken chain: CAA-NOT-DNSSEC | indeterminate: `dnssec_validated` None, nothing asserted |
| `dns.py:check_dane → validate_denial` | authenticated denial of the TLSA (NSEC/NSEC3) | a denial validated to the root: no DANE | not validated: the absence is not asserted (`DaneInfo` with no records and no proven denial) |
| `dns.py:check_dane → validation_status` | DNSSEC of the TLSA | broken chain: DANE-NOT-DNSSEC | indeterminate: DANE-UNVERIFIED, TLS signalling not assessed |
| `dns.py:domain_dnssec_status → validation_status` | DNSSEC of the MX RRset | BOGUS with the DS answered: DNSSEC-UNSIGNED/BROKEN | INDETERMINATE: DNSSEC-UNVERIFIED |
| `dns.py:tlsa_pin → validation_status` | DNSSEC of that TLSA | authenticated, or an authenticated denial | indeterminate: `None`, as above |
| `domain_findings.py:_autoconfig_findings → advertised_socket_types` | HTTPS GET of autoconfig and .well-known | refusal, TLS alert or a status other than 200 at both places | timeout or cut: `None`, PROVISIONING-LOOKUP-FAILED naming only the places that did not answer |
| `domain_findings.py:_autodiscover_findings → http_redirect_method` | plain-HTTP GET of Autodiscover (and the A of autodiscover.<domain>) | NXDOMAIN, refusal or a status that is not 3xx | accepted and silent, timeout or cut: PROVISIONING-LOOKUP-FAILED |
| `domain_findings.py:_autodiscover_srv_findings → query_srv_records` | SRV _autodiscover._tcp | NXDOMAIN or no SRV | PROVISIONING-LOOKUP-FAILED |
| `domain_findings.py:_dnssec_findings → domain_dnssec_status` | the domain's DNSSEC status | see `dns.py:domain_dnssec_status` | DNSSEC-UNVERIFIED |
| `domain_findings.py:_dnssec_findings → ds_digest_types` | DS of the domain | no DS | with a BOGUS status: DNSSEC-UNVERIFIED, never "unsigned" |
| `domain_findings.py:_dnssec_findings → uses_weak_dnssec_algorithm` | DNSKEY of the domain | modern algorithms | `None`: DOMAIN-LOOKUP-FAILED |
| `domain_findings.py:_mx_cname_findings → is_cname_alias` | A of each MX (a CNAME?) | an answer without a CNAME | `None`: DOMAIN-LOOKUP-FAILED |
| `domain_findings.py:_report_authorized → query_txt` | TXT <domain>._report._dmarc.<dest> | no DMARC record: DMARC-EXTERNAL-RUA-UNAUTHORIZED | `None`: DOMAIN-LOOKUP-FAILED |
| `domain_findings.py:_srv_findings → query_srv` | SRV of the cleartext services | NXDOMAIN, no SRV or "." | DOMAIN-LOOKUP-FAILED |
| `fcrdns.py:_addresses → query_a` | A of an MX or of a PTR name | no addresses: MX-NO-ADDRESS | `lookup_error`: FCRDNS-LOOKUP-FAILED |
| `fcrdns.py:_addresses → query_aaaa` | AAAA of the same | as above | as above |
| `fcrdns.py:evaluate → query_ptr` | PTR of each address | no PTR: FCRDNS-NO-PTR | FCRDNS-LOOKUP-FAILED, neither NO-PTR nor MISMATCH |
| `mtasts.py:evaluate → _fetch_policy` | HTTPS GET of the policy (TLS 1.3 and 1.2) | the server answers and does not serve it: refusal, TLS alert, an HTTP status other than 200 or a type that is not text/plain: MTASTS-UNREACHABLE with the reason | timeout, cut or an HTTPS that accepts and stays silent on either version (`mtasts.fetch_undetermined`): DNS-LOOKUP-FAILED, neither MTASTS-UNREACHABLE nor STARTTLS-STRIPPABLE (it may be in enforce), profiles "not assessed" |
| `mtasts.py:evaluate → query_txt` | TXT _mta-sts | no record: MTASTS-MISSING | `MtaStsPolicy.error` with no record: DNS-LOOKUP-FAILED, TLS signalling not assessed, STARTTLS-STRIPPABLE not asserted |
| `pki/crl.py:ask_crl → http_request` | GET of the CRL of each distribution point of each certificate of the chain (leaf and intermediates, asked of its issuer); a point's `http://` URLs in turn, at most 4 per certificate | "not revoked" only with authentic, current, complete CRLs (no delta, no unknown critical extension) whose `IssuingDistributionPoint` matches the point and the kind of certificate and that together cover every reason (RFC 5280 §5.2, §6.3.3); "revoked" with any that lists it | no status (no answer, a CRL out of scope, expired, unreadable or not covering every reason): `revocation` not measured and `CERT-REVOCATION-UNKNOWN`; only `ldap://` is said, not a cut |
| `pki/ocsp.py:check_ocsp → http_request` | OCSP POST for each certificate of the chain (leaf and intermediates), each `http://` URL in turn | an authentic answer with a `good` or `revoked` status; one with none (`tryLater`, not authentic, stale, `unknown`, an HTTP error) is not, and the next URL is asked | none with a status (and no CRL that says it): `revocation` not measured and `CERT-REVOCATION-UNKNOWN` |
| `scanner.py:_build_and_complete_chain → http_request` | GET of the AIA intermediate (done by its `fetch`, below) | — | `aia` not measured only when no URL could be fetched; the chain says so (`aia_unanswered`), and for the MTA-STS policy it is `DOMAIN-LOOKUP-FAILED`, never "certificate not valid" |
| `scanner.py:_discover_srv_endpoints → query_srv_records` | RFC 6186 SRV | NXDOMAIN or no SRV | the target's error (exit 3) |
| `scanner.py:_measure_certificate → check_caa` | CAA of the host and its ancestors, and its DNSSEC | none publishes CAA; broken chain: CAA-NOT-DNSSEC | `CaaInfo.error`: CAA-LOOKUP-FAILED, `caa` not measured; DNSSEC indeterminate: `dnssec_validated` None, nothing asserted |
| `scanner.py:_measure_certificate → check_dane` | TLSA _port._tcp.host and its DNSSEC | no TLSA; broken chain: DANE-NOT-DNSSEC | `DaneInfo.error`: DANE-LOOKUP-FAILED, `dane` not measured, TLS signalling not assessed; DNSSEC indeterminate: DANE-UNVERIFIED |
| `scanner.py:_mtasts_cert_findings → retrieve_certificate` | certificate of mta-sts.<domain>:443, to authenticate the MTA-STS policy | a certificate that does not validate for that host, a refused connection or a TLS alert: MTASTS-POLICY-CERT-INVALID | timeout, cut or a server that accepts and stays silent (`webclient.undetermined`): DOMAIN-LOOKUP-FAILED, the policy neither authenticated nor refuted (`authenticated` None), STARTTLS-STRIPPABLE not asserted, profiles "not assessed" |
| `scanner.py:_record_tlsa_pin → tlsa_pin` | TLSA of a service without TLS, and its DNSSEC | authenticated absence: `tlsa_absent` | `None`: neither `dane_downgrade` nor `tlsa_absent`, the profile reads it as not measured |
| `scanner.py:_resolve_hosts → query_mx` | MX of the domain | empty NOERROR or NXDOMAIN: implicit MX (RFC 5321 5.1) | nothing scanned, `mx_lookup_failed`, the target's error |
| `scanner.py:_run_active_probes → check_open_relay` | open relay (with `--active`): RCPT to a foreign domain | the server refuses the recipient | cut or timeout: the probe is lost (`budget.lost_since`) and confirms nothing; `active` not measured |
| `scanner.py:_run_active_probes → check_starttls_injection` | STARTTLS injection (with `--active`) | the server does not run what came in the clear | no TLS handshake or a cut: the probe is lost and confirms nothing; `active` not measured |
| `scanner.py:_run_active_probes → check_user_enumeration` | VRFY/EXPN (with `--active`) | the server confirms no user | cut or timeout: the probe is lost and confirms nothing; `active` not measured |
| `scanner.py:fetch → http_request` | GET of the AIA intermediate, each `http://` URL in turn (inside `_build_and_complete_chain`) | — | `aia` not measured only when no URL could be fetched (`webclient.is_fetch_failure`); one that answers with something else is an answer |
| `spf.py:_count_domain → query_txt` | TXT of an include/redirect | no SPF: SPF-INCLUDE-BROKEN (permerror) | `lookup_errors`: DNS-LOOKUP-FAILED, SPF not evaluated (temperror) |
| `spf.py:_redirected_all_qualifier → query_txt` | TXT of the redirect target | no `all`: neutral | recorded by `_count_domain`; no SPF-NEUTRAL |
| `spf.py:evaluate → query_txt` | TXT of the domain | no SPF: SPF-MISSING | `SpfPolicy.error`: DNS-LOOKUP-FAILED, nothing suggested |
| `tlsrpt.py:evaluate → query_txt` | TXT _smtp._tls | no record: TLSRPT-MISSING | `TlsRptPolicy.error`: DNS-LOOKUP-FAILED |

## The public distribution

`make dist` (which runs `tools/release.py`) assembles the **public** tree — the
package, the launcher, the docs and the container files — leaving out the internal
parts (tests, lab, tooling) and verifying that no docs link is broken, that no page
is orphaned, that no private infrastructure leaks, and that `docs/es` and `docs/en`
carry the same files. It never uploads anything: it only writes under `dist/`.

## The language conventions

User prose is written in **both languages** (Spanish and English), paired by
filename. Code comments and the keys of machine formats (JSON, SARIF…) are in
**English**. The internal-code READMEs (`tests/`, `tools/`, `lab/`) are in Spanish
and marked **Internal**.

Everything a person reads comes out of the **catalogue** (`messages.py`), never
out of a literal inside the engine that raises it. That holds for **errors** too:
an exception does not carry a finished sentence, it carries a **key and its
arguments** (`TranslatableError`, in `errors.py`). Whoever prints it picks the
language with `exc.localised(t)`; whoever handles it matches on `exc.key`, which
is a stable identifier, rather than on English prose; and the data — a path, a
specification, a port, the words of an operating-system error — travels as an
argument and is never translated. `str(exc)` renders the catalogue's English
entry, for a library user with no translator, so the English wording lives in
exactly one place.

`tests/test_i18n_reports.py` enforces it: it renders the richest report the tool
can produce in Spanish and fails on any line that reads as English prose. Its
vocabulary is split in two — words correct Spanish never spells ("the", "must",
"without", "cannot"), of which **one** is enough to mark a line, and ambiguous
ones (Spanish words, DNS classes, category ids, loanwords of the trade) which
still need **two**. A single threshold of two was too slack: embedded English is
short ("empty target", "cannot read the policy") and rarely carries two words off a
list built for report prose.
