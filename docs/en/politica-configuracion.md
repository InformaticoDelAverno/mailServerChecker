# Policy manual — the suggested configuration

Back to the [manual](README.md) · related:
[scoring and grades](politica-puntuacion.md) ·
[algorithms](politica-algoritmos.md) ·
[mail security](seguridad-del-correo.md) ·
[Español](../es/politica-configuracion.md).

Besides the grade and the findings, every report says **what to change**: a configuration
block for the server (Postfix or Dovecot) and the domain's DNS records. This page explains
where each line comes from, what it closes and what it does not, and how it is controlled.
It is what `build_recommendations` in
[`assessment.py`](../../mail_server_checker/assessment.py) and `build_dns_records` in
[`policy_findings.py`](../../mail_server_checker/policy_findings.py) do today.

---

## Three rules

1. **Only for problems present.** No line is a template: each answers a finding of that
   service or domain. A service with nothing to change has no block.
2. **Every line says what it changes and what it removes.** The comment names the versions
   or suites that go away ("This removes TLS 1.0…"), and says whether it is safe to apply
   now (the server already supports everything the line keeps) or whether nothing would
   be left.
3. **It never over-promises.** What no directive fixes (renewing a certificate, upgrading
   the software) is a **comment with no directive**, and a line only counts as "closing" a
   finding when it really removes **everything** that causes it. The fleet remediation
   plan relies on that.

---

## For which software

The block is written for **Postfix** (SMTP) or **Dovecot** (IMAP and POP3). If the
server's greeting names one of them, that one; if it names another (Exim, say) or none,
the usual one for the service, and the block says so on its first line ("the software
could not be identified; Postfix directives…"). Directives use the `name = value` form of
`main.cf` and of Dovecot's configuration; the one exception is requiring TLS on 587, which
is an option of the `submission` service in `master.cf` (`-o smtpd_tls_security_level=encrypt`):
in `main.cf` it would also make the port-25 relay require STARTTLS, which RFC 3207 §4
forbids.

**Dovecot 2.3 and 2.4.** 2.4 renamed several settings and either version refuses to start
on a setting it does not know, so a line with the wrong name takes IMAP and POP3 down.
Dovecot's greeting does not say its version; the only sign on the wire is `IMAP4rev2`,
which only 2.4 advertises. With it, the block uses the 2.4 names; without it, the settings
that changed are given as a **comment with both names** (and the block says the version
could not be told), and only those spelled the same in both are lines to paste
(`ssl = required`, `ssl_min_protocol`, `ssl_cipher_list`).

---

## From finding to directive

| Problem (finding) | Postfix | Dovecot | Closes |
|---|---|---|---|
| No STARTTLS (`NO-STARTTLS`) | `smtpd_tls_security_level = may` (on 587, `-o smtpd_tls_security_level=encrypt` in `master.cf`) | `ssl = required` | that finding |
| Broken STARTTLS (`STARTTLS-BROKEN`) | comment: check the certificate, key and log (the level is already set) | the same | that finding, as an action |
| SSL 2/3 or TLS 1.0/1.1 accepted | `smtpd_tls_protocols` and `smtpd_tls_mandatory_protocols = !SSLv2,!SSLv3,!TLSv1,!TLSv1.1` | `ssl_min_protocol = TLSv1.2` | `protocol-weak` / `protocol-insecure`, if it removes every weak or insecure one |
| Weak or insecure suites | `smtpd_tls_ciphers` and `smtpd_tls_mandatory_ciphers = high` + `smtpd_tls_exclude_ciphers` with the families | `ssl_cipher_list = HIGH:!…` with the families | `cipher-insecure` if it removes every insecure one and `cipher-weak` if it removes every weak one (each on its own), and those families' vulnerabilities (`ANON-CIPHER`, `RC4`, `SWEET32`…) |
| The server does not enforce its suite order (`TLS-NO-CIPHER-PREFERENCE`) | `tls_preempt_cipherlist = yes` | 2.3: `ssl_prefer_server_ciphers = yes`; 2.4: `ssl_server_prefer_ciphers = server` | that finding |
| AUTH in the clear before STARTTLS (`SMTP-AUTH-CLEARTEXT`) | `smtpd_tls_auth_only = yes` | — | that finding |
| Password authentication before TLS (`IMAP-CLEARTEXT-LOGIN`: no `LOGINDISABLED`, or a password `AUTH=`; `POP3-CLEARTEXT-LOGIN`: `USER`, or `SASL` with a mechanism; `MANAGESIEVE-CLEARTEXT-AUTH`) | — | 2.3: `disable_plaintext_auth = yes`; 2.4: `auth_allow_cleartext = no` | those findings |
| Weak DH (`WEAK-DH`) or confirmed Logjam | `smtpd_tls_eecdh_grade = auto` + `smtpd_tls_dh1024_param_file = /etc/postfix/dh2048.pem` | 2.3: `ssl_dh = </etc/dovecot/dh.pem`; 2.4: `ssl_server_dh_file = /etc/dovecot/dh.pem` | `WEAK-DH`, `LOGJAM` |
| TLS compression (`TLS-COMPRESSION`) | `tls_ssl_options = NO_COMPRESSION` | 2.3: `ssl_options = no_compression`; 2.4: no setting (comment: update OpenSSL) | that finding |

**Suite families.** Exclusions only use OpenSSL keywords that remove a whole family, read
from the suite's tags: `anon` → `aNULL`, `null` → `eNULL`, `export` → `EXPORT`,
`rc4` → `RC4`, `3des` → `3DES`, `des` → `DES`, `md5` → `MD5`. A weak or insecure suite no
family covers (a CBC suite with SHA-1, say: weak by the policy but with no keyword of its
own) **is not guessed**: it is named in the comment for you to remove by hand, and the
line then does not count as closing `cipher-weak`. What is weak or insecure is the
[algorithm](politica-algoritmos.md) policy's call: change a category and the block
changes.

**Comment only** (no directive fixes it):

- deprecated SASL mechanisms (`WEAK-SASL-MECHANISM`: `CRAM-MD5`, `DIGEST-MD5`): named for
  you to take out of the mechanism list;
- an incomplete chain (`CERT-INCOMPLETE-CHAIN`): serve the full chain;
- Heartbleed, CCS injection and STARTTLS injection: only an **upgrade** of the software
  closes them;
- everything about the certificate (`certificate-weak`/`-insecure`, expiring soon, weak
  intermediates, must-staple not honoured, a CAA record forbidding issuance…): renew or
  reissue.

---

## The domain's DNS records

For a domain (not for a pinned `host:port`), the findings of its DNS layer come with the
record that closes them, **built from what it already publishes**, not from a template:

| Findings | Suggested record |
|---|---|
| `SPF-MISSING`, `SPF-PASS-ALL`, `SPF-NEUTRAL`, `SPF-SOFTFAIL` | `domain TXT` with the current SPF, term by term: the `all` becomes `-all` and the terms that authorise anybody (ranges wider than /8 or /16, an `include` of a record that allows everything) go; an `a` or `mx` with such a prefix length loses only the prefix (`a/0` → `a`), since it names a real sender. Mechanisms after the first `all` go: no receiver evaluates them, and in front of the new `-all` one would. With no SPF, or no real sender left, `v=spf1 mx -all`, and the comment says so (a bare `-all` would forbid the domain's own mail). A record with `redirect=` and no `all` gets no line: an added `all` would switch the redirect off (RFC 7208 §6.1), so the comment points at the target record |
| `DMARC-MISSING`, `-NONE`, `-INVALID`, `-PARTIAL`, `-SUBDOMAIN-UNPROTECTED`, `-NO-RUA`, `-MULTIPLE` | `_dmarc.domain TXT` with `p=reject` (or the enforcing one it already has), subdomains covered, no `pct`, and the report address it already has or `dmarc@domain` |
| `MTASTS-MISSING`, `-MULTIPLE`, `-UNREACHABLE`, `-INVALID`, `-NOT-ENFORCE`, `-SHORT-MAXAGE`, `-MX-MISMATCH` | `_mta-sts.domain TXT "v=STSv1; id=<date>"` and, in the comment, the policy file: `mode: enforce`, one `mx:` per real exchanger and `max_age: 1209600` (two weeks) |
| `TLSRPT-MISSING`, `-MULTIPLE`, `-NO-RUA`, `-RUA-INVALID` | `_smtp._tls.domain TXT "v=TLSRPTv1; rua=…"` |
| `DANE-MISMATCH` on a service | `_<port>._tcp.<host> TLSA 3 1 1 <SPKI-SHA256>`, with the recipe to compute the digest |
| `DANE-NOT-DNSSEC`, `DNSSEC-UNSIGNED` | comment: sign the zone with DNSSEC (without it DANE is worthless) |

---

## When it appears and how to turn it off

| Format | Server block and DNS records |
|---|---|
| `console`, `html` | yes, unless `--no-config-suggestions` (or the web form's equivalent box) |
| `text` | **always**: it is the report kept to work from |
| `json` | the fleet **remediation plan** (`remediation_plan`), empty with `--no-config-suggestions` (`--summary-only` shortens the screen, not the JSON); each service also carries its `recommendations` |
| `csv`, `sarif`, `openmetrics`, `inventory` | no: they are per-finding or inventory formats |

With more than one service (a single domain with two MX already counts), the
**remediation plan** groups the changes by what would be applied (the same **block** of
directives with the same values —Postfix's two protocol lines are one change, because one
without the other closes nothing—, the same DNS record or the same action), adds up what it
closes wherever it applies, and orders it by the most severe thing it removes, then by
how much it removes and in how many places it applies. A finding no line closes but whose
text says what to do is included too, so the plan does not lose the work configuration
does not do.

---

## Worked example

A Postfix on 25 that accepts TLS 1.3, 1.2 and 1.0, offers
`TLS_RSA_WITH_3DES_EDE_CBC_SHA` next to two AEAD suites and advertises `AUTH` before
STARTTLS. Grade **C** (weak protocol and cipher: base 70, and TLS 1.0 caps at C; see
[scoring](politica-puntuacion.md)); findings `protocol-weak`, `cipher-weak` and
`SMTP-AUTH-CLEARTEXT`. The block that comes out, with its comments:

```
# Accept only TLS 1.2 and 1.3. Safe to apply now: the server already supports everything
# this line keeps. This removes TLS 1.0 -- check that no client or sender still depends on
# them.
smtpd_tls_protocols = !SSLv2,!SSLv3,!TLSv1,!TLSv1.1
smtpd_tls_mandatory_protocols = !SSLv2,!SSLv3,!TLSv1,!TLSv1.1
# Exclude the families the weak or insecure suites belong to. Safe to apply now: […]
# This removes TLS_RSA_WITH_3DES_EDE_CBC_SHA -- […]
smtpd_tls_ciphers = high
smtpd_tls_mandatory_ciphers = high
smtpd_tls_exclude_ciphers = 3DES
# Advertise AUTH only inside TLS, so credentials never travel in the clear.
smtpd_tls_auth_only = yes
```

Applied, the service keeps TLS 1.3 and 1.2 and two AEAD suites; with the
`rsa_pss_rsae_sha256` signature and a valid certificate the protocol class is worth 80
and the rest 100: (80·3 + 100·3 + 100·2 + 100·1 + 100·3) / 12 = 1140 / 12 = **95** →
**A+**, no caps.
