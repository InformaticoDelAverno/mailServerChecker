# mailServerChecker manual (English)

> **Español:** this manual is also available in [Spanish](../es/README.md).

**mailServerChecker** audits the security a mail server offers: the **transport
cryptography** (TLS/STARTTLS on SMTP, IMAP and POP3, the certificate and DANE)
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

The tool separates **two levels**, the two halves of mail security:

- **Per service** (each MX on its port) — a line headed by `[grade/verdict]`, with
  the TLS versions, cipher suites, key-exchange groups, post-quantum stance,
  signatures, strength in bits and the certificate. Below it, that service's
  **findings** (`-`) and **vulnerabilities** (`!`). A service with **no STARTTLS**
  is `F / insecure` outright.
- **Per domain** — the MX records and one line per policy (SPF, DMARC, TLS-RPT,
  MTA-STS, DKIM), plus the **domain findings** (for example `DMARC-NONE`,
  `SPF-SOFTFAIL`, `MTASTS-MISSING`).

The per-service grade is explained in full in
[**How the grade is worked out**](como-se-calcula-la-nota.md).

## Options

| Option | What it does |
|---|---|
| `-p`, `--port` | Default port(s) for targets that pin none (e.g. `-p 25,465,587`). |
| `-f`, `--file` | Read targets from a file (repeatable); `-` is standard input. |
| `-t`, `--timeout` | Per-connection time limit, in seconds (default 6). |
| `--format` | Report format(s): `console` (default), `text`, `html`, `json`, `csv`, `sarif`, `openmetrics` (comma-separated). |
| `-o`, `--output` | Write the report to a file (with several formats, one per suffix). |
| `--lang` | Language of the human-readable text: `en` (default) or `es`. |
| `--list-profiles`, `--list-plugins` | List the available conformance profiles and plugins. |
| `--list-vulnerabilities` | List the vulnerabilities the policy checks (id, severity, name and references), then exit. |
| `--wizard` | Build the command by answering questions, then run it. |
| `--fail-on` | Fail (code `1`) if any finding at or above this severity is reported: `never`, `critical`, `high`, `medium`, `low`, `info` (default `never`). |
| `--require-profile` | Require every target to conform to the named profile (repeatable); fail if any does not. |
| `-q`, `--quiet` / `-v`, `--verbose` | Suppress or expand the per-service progress on standard error. |
| `--color`, `--no-color` | Force or disable the terminal report colour (auto by default, on a terminal). |
| `--summary-only` | Print only the one-line summary per service, without each one's detail. |
| `--notes` | Add the policy's per-algorithm explanations to the text report. |
| `--history-report` | With `--history`, show how the estate's grades moved across the recorded scans. |
| `--export-policy` | Write the effective policy to a file and exit (`--config` chooses the source). |
| `--retries` | Retry a target while it stays unreachable (default 1, i.e. no retry). |
| `--dns-server` | Resolver for the MX/SPF/DKIM/DMARC/DANE/DNSSEC lookups (repeatable; overrides the system one). |
| `--version` | Print the version and exit. |

The **advanced** options — `--active`, `--compare`/`--history`/`--history-report`/`--fail-on`/`--fail-on-regression`/`--fail-on-insecure`,
`--require-profile`, `--config`/`--show-policy`/`--export-policy`, `--ca-bundle`/`--no-trust`, `--concurrency`,
`--retries`, `--dns-server`, `--sni`, `--summary-only`/`--notes`/`--color`/`--no-color`/`-q`/`-v` and
`--plugin-dir` — are covered with recipes in [**Advanced usage**](uso-avanzado.md).

## Report formats

- **`console` / `text`** — the human-readable summary for a terminal.
- **`html`** — a self-contained single-file report (no external resources), to share
  or archive; it adapts to the light/dark theme.
- **`json`** — the full report, to automate on (the whole scan structure).
- **`csv`** — one row per service, for a spreadsheet or an inventory.
- **`sarif`** — SARIF 2.1.0, to surface the findings in a CI's code view.
- **`openmetrics`** — Prometheus metrics (a gauge per service + totals), for a
  dashboard that watches grades and vulnerabilities drift.

```sh
./mail-server-checker example.com --format json -o report.json
```

## The interactive wizard

Do not want to learn the options? The **wizard** (`-w` / `--wizard`) asks them one
at a time —targets and pasted inventory, SNI and ports; the standards to evaluate;
the report formats and the output file, and whether to fail on an insecure service;
timings, concurrency and a custom policy; certificate trust; active probing;
history and comparison against a baseline; and plugins—, **shows the command** it
has built and offers to run it:

```sh
./mail-server-checker --wizard
./mail-server-checker -w            # shortcut
```

The wizard **does not scan on its own**: it assembles the same `argv` you would
type by hand, prints it as a copyable command and hands it to the CLI itself, so
what it shows and what it runs are the same by construction. The printed command
can be **saved and re-run** later without the wizard; it ends in `--lang`, so that,
copied to another machine, it keeps producing the report in the same language. It
needs an interactive terminal: if the input is not a TTY it exits with a notice
(exit code 2).

## Exit codes and CI integration

The tool is meant to gate a CI pipeline. The exit code tells three outcomes apart:

| Code | Meaning |
|---|---|
| `0` | Everything was scanned and no CI gate fired (or none was asked for). |
| `1` | A gate you asked for fired: `--fail-on` with a finding at or above the chosen severity, `--require-profile` with a target that does not conform, `--fail-on-insecure` with some **insecure** service, or `--fail-on-regression` with a **regression** against the baseline. |
| `2` | Usage error: missing or invalid targets, the policy could not be loaded, `--wizard` without an interactive terminal, an unknown profile, or an unreadable history/baseline file. |

Without either of those two flags, a scan with findings —or even with F grades—
**exits `0`**: reporting is not failing. It is the flags that turn a result into a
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
- **`--require-profile <id>`** — fails (code `1`) if any target does not conform to
  the named profile (repeatable). A target the profile could not be evaluated
  against does not count as conforming either. It implies evaluating it, as
  `--profile` does.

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

An **additional** way to use the tool, not a replacement: the same audit, the
same policy and the same reports, from a form. Zero dependencies here too (the
server is the standard library's `http.server`). The scan's report downloads in
any of its file formats (`text`, `html`, `json`, `csv`, `sarif`, `openmetrics`),
in the chosen language — one scan, every format.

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
it, alongside the token set `MAIL_SERVER_CHECKER_WEB_BLOCK_PRIVATE=1` (it refuses
targets that resolve to private/loopback/reserved addresses) and start it with no
route to your private ranges (see "Web security" below). The full list of
environment variables and deployment options is in `mail_server_checker/web/README.md`.

The form covers what makes sense on the web: targets and a pasted inventory
(domains, `host:port` and email addresses, with per-line options as in the file),
the mail ports to probe (25, 465, 587, 993, 995), the conformance standards to
evaluate, the report formats, the scanning options (timeouts, concurrency, SNI,
active probing) and certificate trust (your own CA bundle or not validating the
chain). Deliberately CLI-only: history and baseline comparison
(`--history`/`--compare`), which live in the operator's files.

### Web security

The web layer is hardened against the known classes of attack, with tests that
hold it (`tests/test_web.py`):

- **No resource exhaustion.** Every dimension an anonymous caller could inflate
  has a ceiling: body size (2 MB), target count, concurrency, timeout and
  simultaneous scans (past which, `503`). A giant `Content-Length` is refused
  with `413` **without being read**.
- **Defensive headers** on every response: `X-Content-Type-Options: nosniff`,
  `X-Frame-Options: DENY`, a strict `Content-Security-Policy` and
  `Referrer-Policy: no-referrer`. Reports download as attachments, never rendered
  in the origin.
- **The token is compared in constant time** (no timing leak), and the HTML
  report **escapes** everything the scanned server controls — a hostile banner
  cannot inject script.

Two things are fixed not in the code but at the **deployment boundary**:

1. **Scanning arbitrary hosts is the tool's function.** On a trusted internal
  network the open mode (above) is convenient and legitimate. Exposed to the
  internet it is another matter — an SSRF machine: there, close it with
  `MAIL_SERVER_CHECKER_WEB_TOKEN`, turn on
  `MAIL_SERVER_CHECKER_WEB_BLOCK_PRIVATE=1` (refuses targets that resolve to
  private/loopback/reserved addresses — defence in depth) and, for the hard
  guarantee, place it with **no network route** to your internal ranges (an egress
  firewall is the only sure thing; the app-level filter only approximates it,
  because of DNS rebinding).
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
sync.

### The tools it exposes

| Tool | What it does |
|---|---|
| `scan` | Audit. `args` is the CLI's argument vector: `["example.com", "--format", "json"]`. Every command option works. |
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

# Default port(s) for targets that do not pin one                # -p, --port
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
./mail-server-checker --list-profiles                  # --list-profiles

# Require every target to conform to a profile (gate) # --require-profile
./mail-server-checker -f inventory.txt --require-profile mozilla-modern

# Score with your own policy, or dump it and exit      # --config, --show-policy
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
./mail-server-checker -f inventory.txt --format json,html -o audit

# Compare with a baseline and fail if it gets worse    # --compare, --fail-on-regression
./mail-server-checker example.com --format json -o base.json
./mail-server-checker example.com --compare base.json --fail-on-regression

# CI gate with no baseline: fail if anything is insecure   # --fail-on-insecure
./mail-server-checker example.com --fail-on-insecure

# Absolute-severity gate: fail on a critical finding   # --fail-on
./mail-server-checker example.com --fail-on critical

# Summary only, or with per-algorithm notes, or in colour # --summary-only, --notes, --color
./mail-server-checker -f inventory.txt --summary-only
./mail-server-checker example.com --notes
./mail-server-checker example.com --color        # or --no-color to force it off

# Historical series of grades per service, and its movement # --history, --history-report
./mail-server-checker -f inventory.txt --history history.json
./mail-server-checker -f inventory.txt --history history.json --history-report
```

### Information

```sh
./mail-server-checker --version                        # --version
```

## Guides

| Guide | What it explains |
|---|---|
| [`seguridad-del-correo.md`](seguridad-del-correo.md) | What each mail-security feature is (STARTTLS, SPF, DKIM, DMARC, DANE, MTA-STS, TLS-RPT), why it matters, what a problem looks like and what the tool checks. For people new to them. |
| [`como-se-calcula-la-nota.md`](como-se-calcula-la-nota.md) | How what a service offers becomes the A+…F grade: the classes, the weights, the caps and the strength in bits. |
| [`desarrollo.md`](desarrollo.md) | How the tool is built inside (the package map, the ported engine, the `connect` seam) and its quality gates (zero dependencies, ruff/mypy, 100% coverage). |
| [`plugins.md`](plugins.md) | The **detection plugins**: what a data rule cannot compute or correlate. The two guarantees, the `ServerView` contract, and the three kinds (`check`/`vulnerability`/`fleet`), with a manual per kind ([check](plugin-check.md), [vulnerability](plugin-vulnerability.md), [fleet](plugin-fleet.md)). |
| [`politica-algoritmos.md`](politica-algoritmos.md) | The **algorithm** policy (`data/algorithms.json`): what the tool thinks of each TLS version, cipher suite, group, signature and certificate — the six categories, tag-based suite classification, the strength in bits and the grade caps. |
| [`politica-vulnerabilidades.md`](politica-vulnerabilidades.md) | The **vulnerability** policy: how each CVE is written as data (the `protocol`/`cipher_tag`/`all`/`any`/`not` grammar) and the ten it ships, all observed on the wire. |
| [`politica-normativas.md`](politica-normativas.md) | **Compliance** with published standards (Mozilla, BSI, PCI, NIST, FIPS, CNSA, ENS, ANSSI, ISO): what a profile is, how to use it (`--profile`/`--list-profiles`), the pass/fail/not-assessed states, and the 11 crypto profiles it ships. |
| [`uso-avanzado.md`](uso-avanzado.md) | The **advanced** options with recipes: active probing (`--active`), regression tracking (`--compare`/`--history`/`--fail-on-regression`/`--fail-on-insecure`), a custom policy (`--config`/`--show-policy`), certificate trust (`--ca-bundle`/`--no-trust`), concurrency, SNI and external plugins. |

> This index grows with the phases ahead (conformance-policy guides, in the image
> of the sibling repositories).
