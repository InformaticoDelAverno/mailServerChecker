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

```sh
./mail-server-checker mx.example.com:25 --active
```

**Use it only against servers you are authorised to test.** The tool prints a warning
when you turn it on. None of these probes sends a real message: the open-relay probe
goes as far as `RCPT TO` between reserved domains and **never** sends `DATA`.

## Watching for regressions in CI (`--compare`, `--history`, `--fail-on-regression`, `--fail-on-insecure`)

Save a JSON report as a **baseline** and, on each later run, compare against it to see
what changed:

```sh
./mail-server-checker example.com --format json -o base.json      # baseline
./mail-server-checker example.com --compare base.json             # what changed
```

`--history FILE` **accumulates** each run in a JSON-Lines file and prints every
service's grade trend over time. For a **CI gate**, combine `--compare` with
`--fail-on-regression`: the process exits non-zero if any service or domain got worse,
so the pipeline fails on a regression.

```sh
./mail-server-checker example.com --compare base.json --fail-on-regression
```

`--fail-on-insecure` is a **baseline-free** CI gate: the process exits non-zero if any
scanned service earns the **INSECURE** verdict, independent of any comparison. Use it to
break the pipeline the moment a service turns insecure, without keeping a `base.json`.

```sh
./mail-server-checker example.com --fail-on-insecure
```

## A custom policy (`--config`, `--show-policy`)

The grade comes from `data/algorithms.json` (see the [algorithm policy](politica-algoritmos.md)).
With `--config` you can grade against your own copy — to tighten the scale, change
weights or caps, or adapt the classification to your standard — without touching the
bundled one:

```sh
./mail-server-checker example.com --config my-policy.json
```

`--show-policy` prints what the policy recognises (categories, weights, protocols,
groups, signatures, tags, caps and vulnerabilities) and exits; it honours `--config`
and `--lang`, so it is handy for reviewing a custom policy before using it.

## Certificate trust (`--ca-bundle`, `--no-trust`)

By default the certificate chain is validated against the **system trust store**. With
`--ca-bundle` you validate it against your own CA bundle (PEM) — handy for an internal
PKI — while `--no-trust` evaluates no trust against any store and only enumerates the
cryptography (the chain cannot be completed via AIA or receive a trust verdict).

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
a directory. For safety, that directory **must not be writable by group or others**.
The design and the three plugin types are covered in [plugins](plugins.md).

```sh
./mail-server-checker example.com --plugin-dir ./my-plugins
```
