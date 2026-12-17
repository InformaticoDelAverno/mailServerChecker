# mailServerChecker manual (English)

> **Español:** this manual is also available in [Spanish](../es/README.md).

**mailServerChecker** audits the security a mail server offers: the **transport
cryptography** (TLS/STARTTLS on SMTP, IMAP, POP3 and ManageSieve, the certificate and DANE)
**and** the **mail-security layers published in DNS** (SPF, DKIM, DMARC, MTA-STS,
TLS-RPT). It never sends mail and never authenticates: it measures what a server
presents and sums it up as an **A+…F grade** per service and a list of **findings**
per domain.

If these mechanisms are new to you, start with the guide
[**A mail server's security, explained**](seguridad-del-correo.md): it explains
each one from scratch and why it matters. This manual is about **use**.

## Installation

There are no dependencies: just Python 3.9 or later and the standard library.

```sh
git clone <repository-URL> mailserverchecker
cd mailserverchecker
./mail-server-checker --version
```

The `./mail-server-checker` launcher runs the tool from the tree itself, with
nothing installed. If you prefer to install it (`pip install .`), the
`mail-server-checker` and `mail-server-checker-mcp` commands land on your `PATH`.

## Basic use

A **domain** is audited whole: its mail servers are discovered (MX records), each
is probed, and the domain's policy is read from DNS.

```sh
./mail-server-checker example.com
```

A **specific host and port** audit only that transport service (no MX discovery,
no domain policy):

```sh
./mail-server-checker mx1.example.com:587
```

An **email address** is also accepted (its domain is used), as are several targets
at once and a list in a file (one target per line, `#` for comments):

```sh
./mail-server-checker admin@example.com other.example --file inventory.txt
```

## Reading the output

The report answers two questions, in this order: **what is wrong** and **what do I
do**. It opens with a **summary** of the whole run and goes on with one block per
target.

- **Summary** — the counters (targets, services reachable, secure, acceptable,
  needing action, unreachable, with CVEs, average score, findings by severity), the
  **"Fix first"** list (the five worst findings across the run, critical to high,
  each with its target; when the service was reached through an MX or SRV, with the
  target in front: `hostil.test → 127.0.0.1:25`) and the **"Most frequent findings"** (the findings most
  services and domains repeat, by their titles).

  **Every global list has the same cap: five names and "and N more".** It holds for
  "Fix first", the most frequent findings, the HTML's most widespread
  vulnerabilities, the notices of what was not checked, the remediation plan
  ("Applies to…"), the services that meet, fail or could not be judged against each
  standard, the inventory ("where used", the post-quantum ready, what was not
  checked), the header of a reanalysis (the stored reports it came from and, in one
  declaration per check, where it could not re-judge) and the web (the summary, the
  invalid targets and the targets of each scan in the session history). In a
  sentence, "and N more" ends the sentence; after a list or a table it is a line of
  its own, never one more bullet or row. The counts stay whole, the JSON carries the
  lists entire and no target's own detail is cut: nor is each SARIF result's, which
  belongs to a single target.
- **Expiry calendar** — right under the summary, and **for the whole run, not for
  one service**: what runs out inside the window (`--expiry-window DAYS`, 90 by
  default), **nearest date first**, with anything **already past its date at the head
  and marked `expired`**. Each entry says **what** expires (the certificate, by its
  subject), **where** it lives (the domain and the service that presented it) and
  **when** it goes (the date), with the **days left** — or the days since it went. The
  leaf and the chained certificates are both in it: an intermediate that lapses takes
  the service down exactly as a leaf does. The section is **always drawn**: when
  nothing falls inside the window it says so ("Nothing expires within the next 90
  days"), because that sentence is the proof the look was taken and its absence would
  leave the reader guessing. The days are counted **from the instant of the scan**,
  not from today: a reanalysis judges observations taken then, and cannot grant a
  certificate months of extra life merely by being printed later.
- **Fleet remediation plan** — between the summary and the detail, grouped by **the
  change to apply** instead of by server: first what closes the worst thing, then
  what closes the most, then what applies in the most places. Each entry is numbered
  and says which kind of change it is — a **server directive**, a **DNS record**, or
  an **action** with nothing to paste —, how many findings it closes and at what worst
  severity, where it applies (the services for a directive, the domains for a record;
  past five names those five are kept and the rest counted, "and N more", the common cap of every list) and the
  recommendation's comment, which says what stops being accepted once it is applied.
  When that comment is **not the same everywhere** — each server names what it itself
  offers —, the entry says whose comment it is showing and asks you to read each
  server's own block before rolling the line out; when they agree it says nothing. It
  appears when there is **more than one endpoint or more than one target** — a domain
  with several MX is already a fleet — and goes away with `--no-config-suggestions`
  or `--summary-only`.
- **Per domain** — the MX records and one line per policy (SPF, DMARC, TLS-RPT,
  MTA-STS, DKIM, BIMI); the **domain findings** (for example `DMARC-NONE`,
  `SPF-SOFTFAIL`, `MTASTS-MISSING`), each with its severity, its explanation and its
  **"Fix: …"**; and the **suggested DNS records** (the corrected SPF TXT, `_dmarc`,
  `_mta-sts` with the policy file, `_smtp._tls`, the TLSA owner…), only for the
  findings present.
- **Per service** (each MX on its port) — the heading `[grade/verdict] host:port
  protocol · STARTTLS|implicit TLS`; the **"Grade X driven by: …"** line saying what
  limits the grade (the caps that fired, the weak or insecure classes, the missing
  STARTTLS) and **"Strength limited by: …"**; the **findings** and
  **vulnerabilities**, worst first, each with severity, explanation, affected items,
  **"Fix: …"** and references; the **suggested configuration** (Postfix for SMTP,
  Dovecot for IMAP/POP3: each directive under a comment saying what it changes and
  what it removes; certificate findings are not configuration, and the block says
  so); the conformance per profile; and, last, the **technical detail** of
  everything measured (versions with their category, suites grouped by category,
  groups, signatures, strength, certificate and chain, DANE, CAA, handshake
  features). A service with **no STARTTLS** is `F / insecure` outright.

The per-service grade is explained in full in
[**How the grade is worked out**](como-se-calcula-la-nota.md).

Under each service's heading, the **strength** line sums up the effective security:
"Strength: 112 bits — transitional (acceptable through 2030 under NIST SP 800-57;
plan the migration now); limited by: cipher suites" — the bits of the weakest link,
the level with its explanation, and the **classes** that hold it down, named, not as
internal keys.

**What was not checked is said, in every format.** Under the summary, one line per gap:
the **active probes not run** (no `--active`: Heartbleed, ROBOT, open relay… are not
assessed, which is not passed), **certificate trust not evaluated** (`--no-trust`), the
services scanned **only in part** (`SCAN-INCOMPLETE`), the domains and services whose
**DNSSEC could not be validated** (`DNSSEC-UNVERIFIED`, `DANE-UNVERIFIED`: neither broken
nor unsigned is claimed there) and the services whose **SASL mechanisms inside TLS could
not be read** (a weak mechanism announced only there was not checked; the service detail
says why: `handshake`, `refused` or `network`), and on which services an **active probe asked nothing** (it did
not complete its hello or its measure was lost: what it looks for was not checked; the detail
says which and why). Past five places a line counts the rest.
The machine formats carry the same list, from the same source: the **SARIF** has one
`invocations[0].toolExecutionNotifications` entry per gap (level `warning`, the sentence,
`descriptor.id` = `active-probes`, `trust`, `incomplete`, `dnssec`, `tls-auth`,
`probes-not-tested` or `target-error`, and the places as `locations`), `executionSuccessful: false` when a service
is incomplete or a target could not be scanned whole (its MX lookup, an MX or SRV name, the
domain checks not finished), and `run.properties` with `activeProbes`
(`run`/`not-run`/`unknown`), `certificateTrust` (`evaluated`/`not-evaluated`/`unknown`),
`incompleteServices`, `targetErrors` and `notChecked`; the **CSV** has `active_probes`
(`run`/`not-run`) on every service row, `cert_trust` (`not-checked` with `--no-trust`),
`incomplete`/`unmeasured`, `tls_auth_unread`, `probes_not_tested` (`probe:reason`, with
`handshake`, `cut`, `version` or `client-certificate`) and `target_error` (the target's error, on all its rows); the **inventory** has the row "Targets not scanned whole" and its table; the
**OpenMetrics** has `mail_server_checker_scan_not_checked{kind="…"}` (1 for the whole
run, else the number of places); the **JSON** has `active_probes`, `trust_evaluated` and,
per service, `incomplete`, `unmeasured` (with `unmeasured_causes`: `unsupported`, `too-long` or `client-certificate`
for what the network did not cause), `tls_auth_unread` and `probes_not_tested`. An empty vulnerability
list next to "active probes not run" is "not assessed", never clean.

## Conformance

**No standard is evaluated by default**: a profile measures against one specific
standard, and telling you that you conform to one you never asked for is noise. Where
the section would go, the report prints a single line:

```
Standards conformance: not assessed. Use --profile <id> (--list-profiles shows the ids) or --profile all.
```

```sh
./mail-server-checker example.com --profile mozilla-modern    # one
./mail-server-checker example.com --profile ens,pci-dss-4     # several
./mail-server-checker example.com --profile all               # every shipped profile
```

When profiles are evaluated, the section reads at a glance: **what fails first** --
each profile with the requirements it breaks, the rule text **quoted** exactly as the
standard publishes it, in its own language -- and the requirements that could not be
checked, then those with status **`pass`** on a single line, and finally each one with
status **`not assessed`**, with its reasons. The status is always said the same way and in lower case
inside a sentence, in every format: `pass`, `fail`, `not assessed`; a line that opens with it
starts with a capital, as every line does. Standing on its own -- a cell, a group heading, a
badge, a column heading of the inventory or a count such as "fail: 8, pass: 4, not assessed:
0" -- it is always in lower case, and any capital shown comes from the HTML's style sheet.
Each requirement that could not be checked carries the mark `not verified: `, in lower case
also at the head of a line. A service that could not be scanned is
judged against no standard: it is said once, as unreachable. The section reads:

```
Fail: Mozilla TLS — Modern (mozilla-modern):
  - tls1_0: “explicitly disallowed”
  - not verified: key-exchange groups (not measured)
Pass: pci-dss-4
Not assessed: BSI TR-02102-2 (bsi-tr-02102-2):
  - not verified: 0-RTT early data (not measured)
```

In HTML, a section with more than
six rows is collapsed so it does not bury the rest of the report.

The profiles, their states and what each one measures are in
[**Policy manual — standards**](politica-normativas.md).

## Options

| Option | What it does |
|---|---|
| `-p`, `--port` | Default ports for targets that pin none (e.g. `-p 25,465,587`). The protocol comes from the port: 25, 587 and 465 SMTP; 143 and 993 IMAP; 110 and 995 POP3; 4190 ManageSieve (RFC 5804, the Sieve filter upload, which authenticates with the mailbox password); any other, SMTP with STARTTLS. |
| `-f`, `--file` | Read targets from a file (repeatable); `-` is standard input. |
| `-t`, `--timeout` | Per-connection time limit, in seconds (default 6): a finite number greater than 0 and at most 3600. |
| `--format` | Report formats: `console` (default), `text` (also `txt`), `html`, `json`, `csv`, `sarif`, `inventory`, `openmetrics`. Repeatable or comma-separated; **several formats need `-o`**. An unknown name is an error (exit `2`), never a text report in its place. |
| `-o`, `--output` | Write each format to `<base>.<extension>`, one per format, creating any missing directories; `-o -` is standard output. `console` is always the screen: with `-o` it is still printed there (and when `console` is all you asked for, a warning says `-o` writes nothing). Each file written is announced on **standard error** with "Wrote \<file\>", which `-q` silences. A file that cannot be written is a clean error (exit `2`). |
| `--profile` | Evaluate conformance with a published standard (repeatable, accepts `id,id` and `id@edition`); `--profile all` evaluates every shipped profile. **Without the option no profile is evaluated**, and the report says so in one line. |
| `--lang` | Language of the human-readable text: `en` (default) or `es`; spellings such as `es_ES` or `es-ES` are accepted. A language it does not know warns on standard error and carries on in English. |
| `--list-profiles` | A card per conformance profile: authority, kind, the edition in force and the others, reference, URL, minimum strength and summary. |
| `--list-plugins` | The detection plugins that would load, with their severity, kind, origin and references. |
| `--list-vulnerabilities` | List the known vulnerabilities: the ones the policy checks on every scan and the ones only the `--active` probes confirm (id, severity, name, description and references), then exit. It says that the version-based checks (Exim, Sendmail, Cyrus IMAP) cover only that list, which is not exhaustive. |
| `--explain` | Explain an identifier the tool knows -- an algorithm, a shape tag, a cipher suite, a group, a finding (the mail layer's too, such as `SPF-NEUTRAL` or `DMARC-NONE`), a vulnerability or a conformance profile -- then exit (repeatable). It says **what it is**, **how it is judged and why** (the category or the severity, with the catalogue's explanation and fix), **who says so** (which standards permit, require or forbid it, with their edition) and **the quotation** from the standard itself. If the identifier names two things, both are explained. It needs no target and opens no connection; it composes with `--lang`, `--config` and `--format`. An unknown identifier exits `2`. |
| `--wizard` | Build the command by answering questions, then run it. |
| `--fail-on` | Fail (code `1`) if any finding or vulnerability at or above this severity is reported, the `--active` ones included: `never`, `critical`, `high`, `medium`, `low`, `info` (default `never`). |
| `--require-profile` | Require every target to conform to the named profile (repeatable); fail if any does not. |
| `-q`, `--quiet` / `-v`, `--verbose` | Suppress or expand the per-service progress on standard error; `-q` also silences the "Wrote" lines. |
| `--color {auto,always,never}`, `--no-color` | Terminal report colour: `auto` (default, on a terminal), `always` or `never`; `--no-color` is `--color never`. |
| `-s`, `--summary-only` | Print only the one-line summary per service, without each one's detail (the JSON is not shortened). |
| `--notes` | Add the policy's per-algorithm explanations to the text report. |
| `--no-config-suggestions` | Do not print the suggested configuration block or the suggested DNS records in the console and HTML reports; the `text` report (the one written to a file to work from) always carries them. |
| `--expiry-window DAYS` | How many days ahead the **expiry calendar** looks (default 90). The section is always drawn, including when nothing falls inside the window. It shapes the human formats and the JSON's `expiring` key; CSV and SARIF are per-finding and do not carry it. A whole number from 0 to 36500; any other value is an error (exit `2`). |
| `--history` | Append the run to a history file (JSON Lines, one line per service), besides the usual report (it prints nothing extra); it creates the directory if missing and skips damaged lines. |
| `--history-report` | With `--history`, show each service's grade trend and how the estate moved across the recorded scans. Without `--history`, it warns. |
| `--export-policy` | Write the effective policy to a file and exit: the `--config` one; without it, the one `MAIL_SERVER_CHECKER_CONFIG` names; failing that, the first of the searched places that exists, or else the bundled one (what a scan would use). It first reads and validates it as a scan would (a `--config` that is not a policy gives the same error and exit 2), then refuses an existing destination and, when it cannot write it, says "could not write <destination>: <reason>". |
| `-c`, `--concurrency` | Scan up to N targets at once (default 1): a whole number from 1 to 1000. |
| `-r`, `--retries` | Retry a target while it stays unreachable (default 1, i.e. no retry): a whole number from 0 to 10. |
| `--config` | Score with another policy. Without the option it is looked for, in this order, in `$MAIL_SERVER_CHECKER_CONFIG`, `./mail-server-checker.json`, `~/.config/mail-server-checker/algorithms.json`, `/etc/mail-server-checker/algorithms.json` and finally the bundled copy. |
| `--show-policy` | What the policy in use recognises, which file it was read from and the search order with the chosen one marked, then exit. |
| `--dns-server` | Resolver for every lookup of the scan (repeatable; overrides the system one): the MX/SPF/DKIM/DMARC/TLSA records, the DNSSEC records (without it the delegation is walked from the root servers) and the addresses connected to (without it the system resolver gives them, with a time limit of its own). With it, no name of the scan leaves through anything else. It takes an IP address, not a name (which the system would resolve outside the scan's time limits): a name is a usage error, exit `2`, through MCP too. |
| `--reanalyse` | Re-judge a stored JSON report with today's policy, **without scanning or touching the network** (repeatable). Not combinable with targets, `--file` or `--history` (a reanalysis observes nothing new to add to the series). The report's header says it is a reanalysis, names the source and the original scan's date, and declares what it could not re-evaluate.  It keeps from the source whether the crafted probes ran and whether the trust was evaluated (several sources that disagree: not asserted, and declared), so every format still says what was not checked. |
| `--version` | Print the version and exit. |

With no argument at all, the tool shows the help and exits `0`. The help (`-h`)
groups the options and carries examples, the target format and the exit codes, in
the `--lang` language.

The **advanced** options — `--active`, `--compare`/`--history`/`--history-report`/`--fail-on`/`--fail-on-regression`/`--fail-on-insecure`, `--reanalyse`,
`--require-profile`, `--config`/`--show-policy`/`--export-policy`, `--ca-bundle`/`--no-trust`, `--concurrency`,
`--retries`, `--dns-server`, `--sni`, `--summary-only`/`--notes`/`--no-config-suggestions`/`--expiry-window`/`--color`/`--no-color`/`-q`/`-v` and
`--plugin-dir` — are covered with recipes in [**Advanced usage**](uso-avanzado.md).

## Report formats

- **`console` / `text`** — the human-readable report (the structure in
  [Reading the output](#reading-the-output)); the same renderer, except that
  `console` obeys `--no-config-suggestions` and `text` always carries the suggested
  configuration.
- **`html`** — a self-contained single-file report (no external resources), to share
  or archive; it adapts to the light/dark theme. The same sections: "Fix first", the
  expiry calendar, the fleet remediation plan, findings with their fix, a
  ready-to-paste configuration block and DNS records, the readable technical detail.
- **`json`** — the full report, to automate on (the whole scan structure, including
  the run's `summary`, each service's `recommendations` — with each line's `closes`,
  the identifiers it closes — and each domain's `dns_records`), plus
  **`remediation_plan`**: the plan above as a list, each entry with `kind` (`config`,
  `dns` or `action`), `change`, `comment`, `caveat_target`/`caveat_varies` (which place
  the comment belongs to, and whether it differs from one to the next), `closes`,
  `worst_severity`, `by_severity` and **every** `target`, uncollapsed. The same
  function the human reports print computes it, so a tool that schedules the work reads
  exactly what was printed. The key is **always** there, and empty when the run has no
  plan (a single service or `--no-config-suggestions`; `--summary-only` shortens the
  screen, not the JSON): nobody should
  have to tell "the key is missing" from "the answer is empty". And **`expiring`**: the
  expiry calendar over the same window the human report was drawn with, each entry with
  `kind`, `what`, `domain`, `service`, `host`, `port`, `protocol`, `expires_at` (Unix
  time), `expires_on` (the UTC date), `days` **signed** (negative once it has expired)
  and `expired`. Ordered by the date, expired first, under the same rule: the key is
  always there, and empty when nothing falls inside the window. The document opens
  with **`tool`** (`name`, `version` and the `command_line` that produced it),
  **`scan`** (`finished_at` and `duration_ms`) and **`policy`** (`name`, `version` and
  `source`, the file it was judged with). A report written before those keys existed
  still reads back with `--reanalyse` and `--compare`. The keys are in English, but
  what a person reads as a sentence is in the report's language: every `error`, at any
  depth (a target's, a service's, a protocol version's, the certificate's, its
  revocation's or a DNS policy's), as a sentence with a capital and with the original
  text in `error_detail`; the policies' `dkim_error` (the selector whose lookup failed),
  with the original in `dkim_error_detail`; the `items` of the lookups without an answer
  (`DNS-LOOKUP-FAILED` and the domain's other `*-LOOKUP-FAILED`), with each one's original text
  in `items_detail`; each class's `label` (its identifier is `key`); the chain's
  `signature_note`, also with a capital and with its code in `signature_note_id`
  (`all-verify`, `mismatch`, `no-link`, `unparsed`, `unverified-algorithm`,
  `no-rsa-key`); and each standard's `notes` and `edition`.
- **`csv`** — **one table, one row per entry**. The first columns are, in this
  order, `target,kind,id,title,severity,status,detail,remediation`; every measured
  column of the service follows.
  - `kind`: `finding`, `vulnerability`, `profile` (one per evaluated standard), `ok`
    (a service, or a domain with no service, scanned with no finding and no
    vulnerability; its `profile` rows come besides) and `error` (an unreachable
    service, or a target that could not be scanned whole; `detail` is the error).
    An unreachable service is judged against no standard: it gives its `error` row
    alone, with the error in the report's language. A domain standard on a scanned
    `host:port` is `not assessed` with its reason; a target of which nothing was
    scanned is judged against none. A standard asked for that no target could judge
    is named in the notice "Standards not assessed on any target".
  - Order per target: all its `error`, `ok`, `finding` and `vulnerability` rows (the
    domain's and every service's) first, then all its `profile` rows. Lines end in
    CRLF (RFC 4180).
  - `id`: the finding's, vulnerability's or standard's own (`mozilla-intermediate`).
  - `severity` is empty on `profile`, `ok` and `error` rows; `status` (`pass`, `fail`
    or `not-assessed`) is only on `profile` rows; `remediation` is empty on `profile`
    rows.
  - `detail` carries the whole detail, never cut, joined with `"; "`: a finding's
    items, a vulnerability's evidence and, for a standard, each violation as
    `item (reason)`, unmarked, and then each requirement that could not be checked
    as `not verified: <text>` (`sin comprobar: <texto>` in Spanish), so it never reads
    as one more violation. Each reason is said once. A standard in this tool has no
    caveats of its own: a requirement it could not check leaves it not assessed.
  - The enumerated columns carry the value, the same in both languages: `verdict`,
    `post_quantum`, `cert_trust`, `active_probes` and `strength_level` (`broken`,
    `legacy`, `transitional`, `acceptable`, `strong`, `top` or `unknown`, the JSON's
    `level_id`; the translated label is its `level_label`).

  Domain findings and standards are rows with the service cells empty. For a
  spreadsheet sorted by severity. The SASL
  mechanisms go in `auth_mechanisms` (in cleartext) and `tls_auth_mechanisms` (inside
  TLS), and `tls_auth_unread` says why the ones inside TLS could not be read
  (`handshake`, `refused`, `network`, `client-certificate`, `too-long`: the answer went past the size it may
  have and was cut; `inside-tls` is then not measured either): an empty `tls_auth_mechanisms` cell
  with a reason is "not looked at", not "none".
- **`sarif`** — SARIF 2.1.0 with full **rules** (title, description, help with the
  fix, level, `security-severity` and link), to surface the findings in a CI's code
  view. Each standard evaluated on a target is a result of the rule `profile/<id>`:
  `warning` when it fails, `note` when it could not be assessed, and none when it
  passes with nothing more. The rule is a `warning` only when one of its results is;
  then it carries `security-severity` `"5.5"`; when all are `note`, so is the rule,
  with no `security-severity`. The message is `<Name>: <status> — <detail>`,
  the status (`pass`, `fail`, `not assessed`) in the report's language and the detail
  whole and marked, as in the CSV. The help and description of every rule are in the
  report's language too. Everything that could not be scanned (a service that did not
  answer, a target of which nothing was obtained) is an execution notification
  `target-not-scanned`, level `error`, with "place: error" in the report's language, and
  then `executionSuccessful` is `false`. The known network errors (refused, no answer,
  no route, the name does not resolve, cut) are said in words, the same in every format
  and on the web; any other as "connection error (…)".
- **`inventory`** — the **cryptographic inventory** PCI DSS v4.0.1 requirement 12.3.3
  asks for, in Markdown and in the `--lang` language: scope and exclusions (services
  scanned only in part are counted and named apart, with what was not measured, and are
  not counted as inventoried; the algorithm sections warn that what was not measured is
  absent), the systems
  (service, protocol, announced implementation, grade, post-quantum), every version,
  suite, group and signature in use with its standing and where it is used, the
  certificates, what needs action, post-quantum readiness, the response strategy, the
  outstanding actions and conformance by profile. The sibling checkers write the same
  document for SSH and for web servers.
- **`openmetrics`** — Prometheus metrics (a gauge per service + totals), for a
  dashboard that watches grades and vulnerabilities drift.

When a format a program reads (`json`, `csv`, `sarif`, `inventory`, `openmetrics` or
`html`) goes to standard output, what a person reads beside it —the `--compare`
comparison and the `--history-report` history— goes to standard error instead, so
the document stays valid.

```sh
./mail-server-checker example.com --format json -o report.json
```

## The interactive wizard

Do not want to learn the options? The **wizard** (`-w` / `--wizard`) asks them one
at a time, **shows the command** it has built and offers to run it:

```sh
./mail-server-checker --wizard
./mail-server-checker -w            # shortcut
```

Its first question is **what the run does**, because that decides what is worth
asking afterwards:

- **Scan servers now.** The full walk: targets and pasted inventory, SNI and
  ports; the standards to evaluate; the report formats and the output file, and
  whether to fail on an insecure service; timings, concurrency and a custom
  policy; certificate trust; active probing; history and comparison against a
  baseline; and plugins.
- **Re-judge saved reports** with today's policy, without touching the network
  (`--reanalyse`, see [Advanced use](uso-avanzado.md)). It asks for the report
  files, one per line, and the policy to judge them with; then it carries on with
  everything that composes with them —standards, formats, output file, exit gates
  (`--fail-on`, `--fail-on-insecure`, `--require-profile`), history and
  comparison, presentation and language. It does **not** ask anything that only
  makes sense with a live connection: no targets, no ports, no timeouts, no
  concurrency, no retries, no active probes, no trust store, no plugins. That way
  the command it builds never pairs `--reanalyse` with a target or with `--file`,
  which is exactly what the CLI refuses.

The wizard **does not scan on its own**: it assembles the same `argv` you would
type by hand, prints it as a copyable command and hands it to the CLI itself, so
what it shows and what it runs are the same by construction. The printed command
can be **saved and re-run** later without the wizard; it ends in `--lang`, so that,
copied to another machine, it keeps producing the report in the same language. It
needs an interactive terminal: if the input is not a TTY it exits with a notice
(exit code 2).

## Exit codes and CI integration

The tool is meant to gate a CI pipeline. The exit code tells four outcomes apart, the
same ones as the sibling checkers:

| Code | Meaning |
|---|---|
| `0` | Everything was scanned and no CI gate fired (or none was asked for). |
| `1` | A gate you asked for fired: `--fail-on` with a finding or vulnerability at or above the chosen severity, `--require-profile` with a target that does not conform, `--fail-on-insecure` with some **insecure** service, or `--fail-on-regression` with a **regression** against the baseline. |
| `2` | Usage error: no target, or every target invalid, an unknown format, several formats without `-o`, the policy could not be loaded, `--wizard` without an interactive terminal, an unknown profile, a history/baseline/report file that cannot be read or written. |
| `3` | Some target or service **could not be scanned** (nothing answered, or an **invalid target** beside valid ones: it shows in every format as not scanned), or only **in part** (an incomplete scan: probes that kept failing for a network reason, a time limit reached, a DNS lookup without an answer: SERVFAIL, REFUSED or a timeout is never "no such record"), and no gate fired. |
| `130` | The run was interrupted with Ctrl+C: one line, "interrupted", on standard error, and no report. |

A gate outranks an unreachable service: if one MX has a critical vulnerability and the
other does not answer, `--fail-on high` exits `1`. An unreachable service never exits
`0`. Without gates, a scan with findings —or even with F grades— **exits `0`**:
reporting is not failing. It is the flags that turn a result into a
pipeline failure:

- **`--fail-on-insecure`** — fails (code `1`) if any transport service ends with an
  **insecure** verdict. This is the baseline-free gate: it needs nothing prior,
  just today's scan.
- **`--fail-on-regression`** — together with `--compare baseline.json`, fails (code
  `1`) if any service **got worse** than an earlier JSON report (the grade drops,
  or new findings or vulnerabilities appear). This is the baseline gate: it watches
  for drift.
- **`--fail-on {never,critical,high,medium,low,info}`** — fails (code `1`) if any
  finding at or above the chosen severity is reported, on any service or domain.
  This is the absolute-severity gate, finer than `--fail-on-insecure`: `--fail-on
  critical` only fires on a critical finding, `--fail-on low` on almost anything.
  `never` (the default) gates nothing.
- **`--require-profile <id>`** — fails (code `1`) if the named profile (repeatable)
  is `fail` or `not assessed` on any target: a service that could not be scanned
  (judged against no standard) or a target the profile could not be judged on (a
  domain standard on a `host:port`). A profile not assessed is never shown as `pass`
  nor as `fail`: in the report and on the web card it is `not assessed`; only for the
  exit code does it count as a failure. It implies evaluating it, as `--profile`
  does.

```yaml
# .gitlab-ci.yml
mail-audit:
  image: python:3.12-slim
  script:
    - pip install .
    - mail-server-checker -f inventory.txt --format json,html -o report
                          --fail-on-insecure
  artifacts:
    when: always
    paths: [report.json, report.html]
```

## The three interfaces

The same audit is offered three ways, with identical results:

- **CLI** — the command line of this manual (`./mail-server-checker`).
- **MCP** — a JSON-RPC 2.0 server over *stdio* for agents, with
  `mail-server-checker-mcp` (or `python -m mail_server_checker.mcp`). It exposes a
  `scan` tool (which takes the CLI's own `argv`) and `help`/`list_profiles`/
  `list_plugins`.
- **Web** — a single-scan web interface with `python -m mail_server_checker.web`
  (hardened: security headers, a job queue with a ceiling, and an optional token).
  The `docker-compose.yml` brings it up in a container.

## Web interface

An **additional** way to use the tool, not a replacement: the same scan, the
same policy and the same reports, from a form. Zero dependencies here too (the
server is the standard library's `http.server`). The result is shown on the page
itself and the report downloads in **any of the eight formats**, in the chosen
language — one scan, every format.

```sh
# Locally (listens on 127.0.0.1 by default)
python3 -m mail_server_checker.web
# → http://127.0.0.1:8461/

# In a container, in one shot (uses docker-compose.yml)
make web-up      # builds and starts in the background → http://localhost:8461/
make web-logs    # follow the log
make web-down    # stop and clean up
```

**Open by default (no token, no users, no sign-up).** The convenient shape for
an internal deployment: anyone who reaches the port uses it, on any interface.
The token is the **one switch** that closes it — set it and every `/api` request
must carry `X-Auth-Token` (constant-time compare):

```sh
# Open, on your internal LAN (what `make web-up` does with nothing else)
docker compose up -d --build
# equivalent to:  python3 -m mail_server_checker.web --host 0.0.0.0

# Closed, with a token
MAIL_SERVER_CHECKER_WEB_TOKEN=a-secret make web-up
# or by hand, without compose:
docker run --rm -p 8461:8461 -e MAIL_SERVER_CHECKER_WEB_TOKEN=a-token mailserverchecker-web
```

It scans whatever the container can reach: published without a token it is an
SSRF machine. Keep it on an internal network or behind your TLS proxy; to expose
it, alongside the token set `MAIL_SERVER_CHECKER_WEB_BLOCK_PRIVATE=1` and start
it with no route to your private ranges (see "Web security" below).

What the CLI takes as deployment options arrives by variables and volumes, not
through the form (so no secret and none of the operator's files travel through
the browser):

| Variable | Same as | What it does |
|---|---|---|
| `MAIL_SERVER_CHECKER_WEB_TOKEN` | — | Requires `X-Auth-Token` on every `/api/` call. Empty: open access. |
| `MAIL_SERVER_CHECKER_WEB_BLOCK_PRIVATE=1` | — | Refuses any host of the scan that resolves to a private, loopback, link-local or reserved address (see below). |
| `MAIL_SERVER_CHECKER_CONFIG` | `--config` | Your own policy (the same variable the CLI honours). |
| `MAIL_SERVER_CHECKER_WEB_PLUGIN_DIR` | `--plugin-dir` | Detection plugin directories, `:`-separated. |
| `MAIL_SERVER_CHECKER_WEB_CA_BUNDLE` | `--ca-bundle` | Your own roots to validate chains against (the system's by default). |
| `MAIL_SERVER_CHECKER_WEB_NO_TRUST=1` | `--no-trust` | Does not evaluate certificate trust. |
| `MAIL_SERVER_CHECKER_WEB_ALLOW_ACTIVE=1` | allows `--active` | The form offers the active probes (Heartbleed, ROBOT, open relay, VRFY/EXPN…). Without it they are neither shown nor accepted. |

```sh
# Your own policy and roots
docker run --rm -p 8461:8461 \
  -v $PWD/my-policy.json:/config/algorithms.json:ro \
  -e MAIL_SERVER_CHECKER_CONFIG=/config/algorithms.json \
  -v $PWD/roots.pem:/roots.pem:ro -e MAIL_SERVER_CHECKER_WEB_CA_BUNDLE=/roots.pem \
  mailserverchecker-web
```

**What you see.** The form is short: the domains or servers, one list of
standards with two boxes per row (**evaluate** and **require**, plus "All
standards") and the button. The rest folds under "Advanced options": the ports
to probe (`-p`), timeout, targets in parallel, attempts per service, SNI, DNS
servers, the active probes (only where the deployment allows them), how the
report is presented (summary only, explain each algorithm, leave out the
suggested Postfix/Dovecot configuration and DNS records), the expiry-calendar
window (`--expiry-window`) and a pasted inventory, like the `-f` file. While it
scans, a progress panel says "n of N" and which targets have finished (and
announces it to screen readers). When it ends, the result is shown **on the same
page**:

- cards with the reachable services, the unreachable ones (in red, with the
  reason: a service that is down is never shown as clean), the worst grade with
  the average score, and whether the required standards are met;
- "Fix first", the five critical or high findings to deal with first, with "and N
  more" when there are more;
- one button per download format, with a line saying what each is for;
- the **full HTML report**, the same as `--format html`, inside an isolated
  (`sandbox`) frame.

**Server settings.** At the end of the page, a section says what whoever runs
the web front end decides and the form cannot change: the active probes, certificate chain validation, refusing private and reserved addresses, and the access token. Each setting shows
its state («On»/«Off», in words), what it means for your scans and, in small
print, the environment variable the administrator changes it with. When the active probes did not run, the result and the report say so: what only
they detect is not assessed, not passed. Chain validation shows as on only when
the trust store holds roots, and says how many. The
full report reads on a phone too: long strings (fingerprints, algorithm names,
URLs) wrap, tables scroll inside their own box (the algorithm tables become
cards) and configuration blocks scroll on their own.

Switching language (EN/ES, top right) loses nothing that was ticked, and a
result on screen is shown again in the new language: the server judges the same
observations again, without scanning again. The session's scans stay in a list
to go back to any of them (while the server keeps them: the last 64). The page
follows the system's light or dark mode and works on a phone. The downloaded
JSON carries in `tool.command_line` the CLI command that runs the same scan.
Deliberately CLI-only: history, comparison and reanalysis (`--history`,
`--compare`, `--reanalyse`), which live in the operator's files.

**Token.** With `MAIL_SERVER_CHECKER_WEB_TOKEN` set, open the page once with
`?token=…`: the page keeps it for that tab, takes it out of the address bar and
always sends it in the `X-Auth-Token` header, downloads and the report included.
It never travels in a URL.

**For probes.** `GET /healthz` answers `ok` with no token and no disk read (the
Dockerfile's `HEALTHCHECK` uses it), and `HEAD` works on `/` and `/healthz`. The
whole API is described in `mail_server_checker/web/README.md`.

### Web security

The web layer is hardened against the known classes of attack, with tests that
hold it (`tests/test_web.py`, `tests/test_web_interface.py`):

- **No resource exhaustion.** Every dimension an anonymous caller could inflate
  has a ceiling: body size (2 MB), target count, ports (16, no repeats), services
  per request (targets by ports, 2048), concurrency, timeout, attempts, DNS servers
  and simultaneous scans (past which, `503`). A giant `Content-Length` is refused
  with `413` **without being read**. A domain gets at most 10 MX hosts and 16 SRV
  services scanned (what is left out is said).
- **No job holds its slot for ever.** Every connection, every service and every
  domain's checks have a total allowance of waiting for the network (not only per
  read; it counts the waiting, not the wall clock), name resolutions included, and
  every job at
  most 30 minutes: past it the job stops, keeps what it measured, says what it did
  not and ends as `timeout`. Running jobs are never forgotten to make room. A
  client has 15 s to send its whole request, and connections waiting for their
  request are capped at 32 (the longest-waiting one is cut): idle or slow ones
  cannot take `/healthz` down.
- **Defensive headers** on every response: `X-Content-Type-Options: nosniff`,
  `X-Frame-Options: DENY`, a strict `Content-Security-Policy` and
  `Referrer-Policy: no-referrer`. Downloads are attachments; the report on the
  page has a CSP of its own with `sandbox`, with no access to the page or the
  token.
- **The token is compared in constant time**, byte by byte (no timing leak, and
  a header with non-ASCII characters is a `401`, not a crash), and the HTML report
  **escapes** everything the scanned server controls — a hostile banner cannot
  inject script.
- **The internal-address filter covers the whole scan.** With
  `MAIL_SERVER_CHECKER_WEB_BLOCK_PRIVATE=1` checking the name typed in the form is
  not enough: a domain decides where its MX, its SRV records, `mta-sts.<domain>`,
  autoconfig/autodiscover and its certificates' OCSP, CRL and AIA URLs point.
  Every connection the scan opens goes through the tool's network layer, which
  resolves the name, refuses it if **any** address is internal and connects to the
  address it checked (it does not resolve again). An address typed in the form is
  refused at once; a name is judged by the job, under its own limits, never in the
  request's thread (a DNS server that does not answer cannot hold the web server),
  and one that points inside ends as that target's error. DNS servers named in the form are filtered
  the same way, and so are the UDP queries of the iterative DNSSEC resolution
  (which follow the delegations of the domain's owner; glue is only taken inside
  the delegated zone). "Internal" is every address that is not public
  (`not is_global`): 100.64.0.0/10 (CGNAT), fec0::/10 and the IPv4 an IPv6
  carries (mapped, 6to4, NAT64) included.
- **A URL a certificate names is fetched as a URL, never as raw bytes.** The OCSP,
  CRL and AIA URLs are the scanned server's choice and go into the request line and
  the `Host` header, so only plain `http://` with a host name or IP literal and a
  valid port is taken; any control character, space, DEL or non-ASCII byte refuses
  the URL (a CR or LF would let the server make the tool send requests of its own,
  with its method and headers, to any host and port), a `user@` is refused, and the
  path is percent-encoded. A refused URL is never contacted: the intermediate
  (`aia`) or the revocation (`revocation`) it was for is reported as not measured,
  like one whose server did not answer.

Two things are fixed not in the code but at the **deployment boundary**:

1. **Scanning arbitrary hosts is the tool's function.** On a trusted internal
  network the open mode (above) is convenient and legitimate. Exposed to the
  internet it is another matter — an SSRF machine: there, close it with
  `MAIL_SERVER_CHECKER_WEB_TOKEN`, turn on
  `MAIL_SERVER_CHECKER_WEB_BLOCK_PRIVATE=1` (defence in depth) and, for the hard
  guarantee, place it with **no network route** to your internal ranges (an egress
  firewall is the only sure thing; the app-level filter only approximates it).
2. **`http.server` is the standard library's basic server, not a hardened edge.**
  For the internet, put it **behind a reverse proxy** that terminates TLS,
  rate-limits and rejects malformed requests.

> In one line: treat it as an **internal** tool unless you have set a token/filter
> **and** put a TLS proxy in front.

## MCP interface

A **third** way to use the tool, beside the command line and the web, for a
**language model** to drive it: an **MCP** (Model Context Protocol) server. The
same audit and the same reports as the other two, spoken over **JSON-RPC 2.0 on
stdio** — one JSON message per line, the MCP stdio transport. Zero dependencies
here too: the standard library only, **no SDK, no framework**.

### Requirements

**Python 3.9 or newer. Nothing else** — like the CLI. The MCP server needs no
network to start, no credentials, and no configuration file of its own: it
launches, speaks JSON-RPC over its standard input/output, and inherits the
environment of the client that starts it (so it can be copied to a jump host and
registered there, just like the CLI).

### Installation

Two paths, depending on whether you install the package or run it from the
repository.

**a) Installed (recommended for configuring a client).** `pip install .` leaves
**two** commands on the `PATH`: the CLI and the MCP server. With the command on
the `PATH`, the client configuration is just its name.

```sh
pip install .            # inside the repository (or `pipx install .`)
mail-server-checker-mcp --version     # check it installed
```

> Tip: `pipx install .` installs it isolated in its own environment and leaves the
> commands on the global `PATH`, which is exactly what an MCP client needs to find
> them without activating any virtualenv.

**b) From the repository, without installing.** Equivalent to the above but by
running the module; you must tell Python where the package is (with `-m` from the
repository root, or with `PYTHONPATH`):

```sh
cd /path/to/mailserverchecker
python3 -m mail_server_checker.mcp --version
```

### Configuring it in an MCP client

The server is **not run by hand** in a terminal — it speaks JSON-RPC, not to a
person: you **register its command** in an MCP client, which starts it for you and
speaks the protocol. The canonical form, common to almost every client, is an
entry under `mcpServers`:

```json
{
  "mcpServers": {
    "mail-server-checker": {
      "command": "mail-server-checker-mcp"
    }
  }
}
```

**Claude Desktop.** Edit `claude_desktop_config.json` (Settings → Developer → Edit
Config), add the entry above, and **restart** the app. Its location:

| System | Path |
|---|---|
| macOS | `~/Library/Application Support/Claude/claude_desktop_config.json` |
| Windows | `%APPDATA%\Claude\claude_desktop_config.json` |
| Linux | `~/.config/Claude/claude_desktop_config.json` |

**Claude Code.** Register it with a command (choose the scope with `-s`
`local`/`user`/`project`), or drop a `.mcp.json` in the project root with the same
`mcpServers` block:

```sh
claude mcp add mail-server-checker -- mail-server-checker-mcp
claude mcp list                     # check it appears and connects
```

**Other clients** (Cursor, VS Code, Zed…). They all consume the same
`command`/`args`/`env` shape; only where the file lives changes (e.g.
`.cursor/mcp.json` in Cursor). See the client's documentation for the exact path.

**Ollama.** Ollama runs models **locally**, but it is **not itself an MCP
host**: it does not start MCP servers on its own. To give it this tool, use an
MCP client or bridge that also talks to Ollama. The most direct is **mcphost** (an
open-source MCP host that works with Ollama models): point its config at the
server command,

```json
{ "mcpServers": { "mail-server-checker": { "command": "mail-server-checker-mcp" } } }
```

and launch it with `mcphost -m ollama:llama3.1 --config that-file.json`. Other
clients that pair Ollama with MCP are oterm, LibreChat and Open WebUI.

**Without installing (using the repository).** If you would rather not install the
package, point the client at `python3 -m` and tell it which directory to run in:

```json
{
  "mcpServers": {
    "mail-server-checker": {
      "command": "python3",
      "args": ["-m", "mail_server_checker.mcp"],
      "cwd": "/path/to/mailserverchecker"
    }
  }
}
```

> If your client does not support `cwd`, use `"env": { "PYTHONPATH": "/path/to/mailserverchecker" }`
> instead. With the package **installed** none of this is needed: the command name
> is enough.

### Checking it works

Before configuring the client you can verify the server by hand: feed it one or
two JSON-RPC messages on standard input and it answers on standard output.

```sh
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize"}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
  | mail-server-checker-mcp
```

It must print two JSON lines: the first with `serverInfo` (`mail-server-checker-mcp`
and the version), the second with the tool list. If instead you see an import
error, the package is not on the `PATH`/`PYTHONPATH` (check the installation).
Once in the client, `scan` with `args: ["example.com"]` launches a real audit.

### Why it loses no option

Parity with the CLI is **by construction, not by upkeep**: every tool call ends by
running the very same `mail_server_checker.cli.main` the terminal runs, with its
output captured. The `scan` tool takes the CLI's own `argv`, so **everything the
command does, the MCP does** — there is no parallel schema for anyone to keep in
sync — **except** what reads or writes files on the machine: the arguments are
written by a model that reads what the audited servers send, so `-f`, `-o`,
`--history`, `--history-report`, `--compare`, `--reanalyse`,
`--fail-on-regression`, `--config`, `--ca-bundle`, `--plugin-dir`,
`--export-policy` and `--wizard` are refused (in any spelling: abbreviated, with
`=` or attached). It is an **allow-list**, not a deny-list: only the options that
shape the scan and its report pass, and an option the CLI gains tomorrow is refused
until someone adds it. The report is the tool's output. That output comes **fenced as
untrusted data** (two lines carrying the same random token), and every call has a
limit of 15 minutes: past it the scan stops and returns what it measured.

### The tools it exposes

| Tool | What it does |
|---|---|
| `scan` | Audit. `args` is the CLI's argument vector: `["example.com", "--format", "json"]`. Every command option works except those that read or write files (see above). |
| `help` | The full CLI help (every option), in the chosen language (`lang`). |
| `list_profiles` | List the available conformance profiles. |
| `list_plugins` | List the detection plugins that would load. |
| `list_vulnerabilities` | List the known vulnerabilities the policy checks for. |
| `show_policy` | Show the active scoring policy: classes, weights, grade ladder, source. |

It implements the MCP methods `initialize`, `tools/list`, `tools/call` and `ping`.
**Exit codes are information, not failures**: an audit of a weak server exits
non-zero on purpose, so a completed run is never reported as a tool error — the
code is appended to the text. `isError` is reserved for a call that could not be
made (bad arguments) or an unexpected exception, which is caught so **one tool can
never take the server down**.

> ⚠️ An MCP gives a language model the ability to **launch audits** — and, with
> `--active` in `args`, more intrusive traffic. The same legal limits as the CLI
> apply: scan only what you are authorised to test. The MCP server opens **no**
> port and does not listen on the network (unlike the web interface): it speaks
> only over stdio with the client that starts it, so the `MAIL_SERVER_CHECKER_WEB_*`
> variables do **not** apply to it.

## Cookbook: one example per option

Everything that follows is copyable as-is. It is ordered by what you want to
achieve, not by the order of `--help`.

### The easiest way: the wizard

```sh
# Interactive mode                                   # -w, --wizard
./mail-server-checker --wizard
./mail-server-checker -w

# In Spanish (the wizard, the help and the reports)  # --lang
./mail-server-checker --wizard --lang es
./mail-server-checker example.com --lang en          # force English
```

### Choosing who to audit

```sh
# A whole domain (discovers its MX and reads its DNS policy)
./mail-server-checker example.com

# A specific host and port (that transport service only)
./mail-server-checker mx1.example.com:25

# An email address (its domain is used), or several targets at once
./mail-server-checker admin@example.com other.example

# Default ports for targets that do not pin one                  # -p, --port
./mail-server-checker example.com -p 25,465,587,993,995

# From an inventory file (or from stdin)                         # -f, --file
./mail-server-checker -f inventory.txt
printf '%s\n' example.com other.example | ./mail-server-checker -f -

# Forced SNI for a pinned IP                                     # --sni
./mail-server-checker 192.0.2.10:25 --sni mx.example.com
```

### Tuning the scan

```sh
# More time per connection and more parallelism      # -t, --concurrency
./mail-server-checker -f inventory.txt -t 15 --concurrency 8

# Active probes (only against authorised servers)     # --active
./mail-server-checker mx.example.com:25 --active

# Retry a target while it stays unreachable           # --retries
./mail-server-checker -f inventory.txt --retries 3

# Use a specific resolver for the DNS lookups         # --dns-server
./mail-server-checker example.com --dns-server 9.9.9.9 --dns-server 1.1.1.1

# Silence or expand the per-service progress          # -q/--quiet, -v/--verbose
./mail-server-checker -f inventory.txt --quiet
./mail-server-checker -f inventory.txt --verbose
```

### Certificate trust

```sh
# Your own roots instead of the system store          # --ca-bundle
./mail-server-checker mx.internal.example.com:25 --ca-bundle ./internal-ca.pem

# Do not validate the chain against any store          # --no-trust
./mail-server-checker example.com --no-trust
```

### Conformance, policy and plugins

```sh
# Evaluate against specific standards                  # --profile
./mail-server-checker example.com --profile mozilla --profile pci
./mail-server-checker example.com --profile all       # every shipped profile
# without --profile none is evaluated, and the report says so in one line
./mail-server-checker --list-profiles                  # --list-profiles

# Require every target to conform to a profile (gate) # --require-profile
./mail-server-checker -f inventory.txt --require-profile mozilla-modern

# Score with your own policy, or dump it and exit      # --config, --show-policy
# (without --config: $MAIL_SERVER_CHECKER_CONFIG, ./mail-server-checker.json, ~/.config, /etc)
./mail-server-checker example.com --config my-policy.json
./mail-server-checker --show-policy

# Write the effective policy to a file and exit        # --export-policy
./mail-server-checker --export-policy my-policy.json

# List the vulnerabilities the policy checks            # --list-vulnerabilities
./mail-server-checker --list-vulnerabilities

# Load your own detection plugins                      # --plugin-dir
./mail-server-checker example.com --plugin-dir ./my-plugins
./mail-server-checker --list-plugins                   # --list-plugins
```

### Reports

```sh
# Several formats in one pass (base + suffix)         # --format, -o
./mail-server-checker -f inventory.txt --format json --format html -o reports/audit
# ...creates reports/ and announces "Wrote reports/audit.json" and "... .html" on standard
# error (-q silences them); without -o, several formats are an error

# The PCI DSS 12.3.3 cryptographic inventory           # --format inventory
./mail-server-checker -f inventory.txt --format inventory -o crypto-inventory

# Read it on screen and archive it at once: console always goes to the screen
./mail-server-checker example.com --format console,html -o audit

# Compare with a baseline and fail if it gets worse    # --compare, --fail-on-regression
./mail-server-checker example.com --format json -o base.json
./mail-server-checker example.com --compare base.json --fail-on-regression

# CI gate with no baseline: fail if anything is insecure   # --fail-on-insecure
./mail-server-checker example.com --fail-on-insecure

# Absolute-severity gate: fail on a critical finding   # --fail-on
./mail-server-checker example.com --fail-on critical

# Summary only, or with per-algorithm notes, or in colour # -s, --notes, --color
./mail-server-checker -f inventory.txt -s
./mail-server-checker example.com --notes
./mail-server-checker example.com --color always | less -R   # or --color never / --no-color

# What expires on me, and how soon                     # --expiry-window
./mail-server-checker -f inventory.txt                  # the next 90 days
./mail-server-checker -f inventory.txt --expiry-window 30    # only the coming month
./mail-server-checker -f inventory.txt --format json -o audit
# …and in audit.json, the `expiring` key with the same list

# Without the suggested configuration block (console and HTML) # --no-config-suggestions
./mail-server-checker example.com --no-config-suggestions
./mail-server-checker example.com --format text -o report   # the text report always has it

# Historical series of grades per service, and its movement # --history, --history-report
./mail-server-checker -f inventory.txt --history history.jsonl        # appends, besides the usual report
./mail-server-checker -f inventory.txt --history history.jsonl --history-report
```

### Information

```sh
./mail-server-checker --version                        # --version

# What is this: no target, no network                  # --explain
./mail-server-checker --explain SPF-NEUTRAL
./mail-server-checker --explain DMARC-NONE --lang es
./mail-server-checker --explain tls1_0 --explain SWEET32   # repeatable
./mail-server-checker --explain nist-sp-800-177        # a standard, too
./mail-server-checker --explain RC4                    # RC4 names two things: both are answered
./mail-server-checker --explain rc4 --format json      # composes with --format
```

## Guides

| Guide | What it explains |
|---|---|
| [`seguridad-del-correo.md`](seguridad-del-correo.md) | What each mail-security feature is (STARTTLS, SPF, DKIM, DMARC, DANE, MTA-STS, TLS-RPT), why it matters, what a problem looks like and what the tool checks. For people new to them. |
| [`como-se-calcula-la-nota.md`](como-se-calcula-la-nota.md) | How what a service offers becomes the A+…F grade: the classes, the weights, the caps and the strength in bits. |
| [`desarrollo.md`](desarrollo.md) | How the tool is built inside (the package map, the ported engine, the `connect` seam) and its quality gates (zero dependencies, ruff/mypy, 100% coverage). |
| [`plugins.md`](plugins.md) | The **detection plugins**: what a data rule cannot compute or correlate. The two guarantees, the `ServerView` contract, and the three kinds (`check`/`vulnerability`/`fleet`), with a manual per kind ([check](plugin-check.md), [vulnerability](plugin-vulnerability.md), [fleet](plugin-fleet.md)). |
| [`politica-algoritmos.md`](politica-algoritmos.md) | The **algorithm** policy (`data/algorithms.json`): what the tool thinks of each TLS version, cipher suite, group, signature and certificate — the six categories, tag-based suite classification, the strength in bits and the grade caps. |
| [`politica-puntuacion.md`](politica-puntuacion.md) | The complete **scoring**: what each grade (A+…F) starts from, the points of each category, the weights, the ladder, every cap, what makes a service "insecure", per-service grades and how they are summarised per domain and per scan (average, worst grade), with examples computed by the engine. |
| [`politica-configuracion.md`](politica-configuracion.md) | The **suggested configuration**: which finding each Postfix/Dovecot directive and each DNS record comes from, what it closes and what it does not, when it appears in each format, the fleet remediation plan and a worked example. |
| [`politica-vulnerabilidades.md`](politica-vulnerabilidades.md) | The **vulnerability** policy: how each CVE is written as data (the `protocol`/`cipher_tag`/`version`/`needs_config`/`all`/`any`/`not` grammar and the `affects` field), the ones observed on the wire, the ones deduced from the greeting's version (undetermined when the greeting carries no package revision) and the ones left out because they could not be verified. |
| [`politica-normativas.md`](politica-normativas.md) | **Compliance** with published standards (Mozilla, BSI, PCI, NIST, FIPS, CNSA, ENS, ANSSI, ISO): what a profile is, how to use it (`--profile`/`--list-profiles`), the pass/fail/not-assessed states, and the 12 crypto profiles it ships. |
| [`uso-avanzado.md`](uso-avanzado.md) | The **advanced** options with recipes: active probing (`--active`), regression tracking (`--compare`/`--history`/`--fail-on-regression`/`--fail-on-insecure`), reanalysis of a stored report (`--reanalyse`), a custom policy (`--config`/`--show-policy`), certificate trust (`--ca-bundle`/`--no-trust`), concurrency, SNI and external plugins. |

> This index grows with the phases ahead (conformance-policy guides).
