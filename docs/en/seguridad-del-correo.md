# Mail server security, explained

This guide explains, from scratch, the security features **mailServerChecker**
checks on a mail server. It is written for someone who does not yet know SPF,
DKIM, DMARC or MTA-STS: each section says **what** the mechanism is, **why it
matters**, **what a problem looks like**, and **what the tool checks**.

Email is old and trusting: the original protocol (SMTP) neither encrypts anything
nor verifies who is sending. Everything that follows is a **layer** added on top
to close those two holes — mail travelling in the clear, and anyone being able to
impersonate your domain. A well-configured mail server has them all; the tool
tells you which are missing.

There are two broad families:

- **Transport** (how mail travels between servers): TLS and STARTTLS, the ways to
  **require** that encryption — DANE and MTA-STS — and to **restrict who issues** its
  certificate — CAA.
- **Sender authentication** (who may send as your domain): SPF, DKIM and DMARC.

Plus a **reporting** layer (TLS-RPT) so you find out about failures, an
**incentive** (BIMI) that only rewards those who already authenticate well, and a
**reputation** signal (FCrDNS) that looks at the reverse DNS of the IP you send from.

---

## Transport: TLS and STARTTLS

**What it is.** When the sending mail server hands a message to the receiving one,
it opens an SMTP connection. By default that connection is **cleartext**: anyone
in the middle of the network (an operator, a wifi, a compromised router) can read
the whole message. **STARTTLS** (RFC 3207) is a command that, right after the two
servers greet each other, **upgrades the connection to TLS** — the same encryption
the web uses for `https` — before the message is sent. There is also **implicit
TLS**: ports that speak TLS from the first byte (465 for submission, 993 for IMAP,
995 for POP3), with no prior command.

**Why it matters.** Without STARTTLS, mail between servers travels readable. With
it, it goes encrypted. It is the difference between a postcard and a sealed
envelope.

**What a problem looks like.** A server that offers **no STARTTLS** can only
receive mail in the clear: the worst transport failure. Just as bad is **advertising
STARTTLS but rejecting the command**, or accepting it and then completing no TLS
handshake (`STARTTLS-BROKEN`): it promises encryption that
does not work, and the mail ends up in the clear. Also counts: offering old
TLS versions (1.0/1.1, retired), or weak cipher suites (RC4, 3DES, "export"
ciphers), or a certificate that is expired, self-signed, whose name does not match
the server's, **signed with SHA-1/MD5** (broken algorithms), with an **RSA key
vulnerable to ROCA** (CVE-2017-15361, the private key is recoverable), with an **RSA public
exponent of 1 or an even one** (anyone signs as it: F, in an intermediate too) or one outside
FIPS 186-5 A.1.1 (odd and 2^16 < e < 2^256; `CERT-RSA-EXPONENT`, which names the leaf or the
intermediate), **without the
`serverAuth`** extended key usage (mis-issued for server TLS), with a **Key Usage that
forbids signing** the handshake (no `digitalSignature`, RFC 8446 §4.4.2.2), **about to expire**
(`CERT-EXPIRING-SOON`), served with an **incomplete chain** (missing intermediates;
`CERT-INCOMPLETE-CHAIN`, which breaks clients that do not complete it via AIA), or with a
**weak intermediate** in the chain (an RSA key under 2048 bits or a SHA-1/MD5 signature on
an intermediate certificate; `CERT-WEAK-INTERMEDIATE`): a chain is only as strong as its
weakest link, so a weak intermediate undermines the leaf however strong the leaf is. It
also checks two chain-validity rules (RFC 5280): that each intermediate is **allowed to
sign certificates** -- if its *KeyUsage* extension omits `keyCertSign` yet it signed the
one below, a strict validator rejects the chain (`CERT-INTERMEDIATE-NO-KEYCERTSIGN`) --
and that the **`pathLenConstraint`** is honored -- if a CA caps how many intermediates may
follow it and the chain exceeds that, `CERT-PATH-LENGTH-EXCEEDED`.

**What the tool checks.** It negotiates STARTTLS on each service (SMTP, IMAP,
POP3) and, once inside TLS, **enumerates** everything the server offers: TLS
versions, cipher suites, key-exchange groups (including **post-quantum
readiness**) and signature algorithms; retrieves and parses the **certificate**;
and detects **known vulnerabilities** (POODLE, DROWN, SWEET32…). It probes **SSL 2.0
separately** (it uses its own framing, not a TLS record): if the server speaks it,
that is DROWN, and if it also offers 40-bit export ciphers the attack is **practical**
(`SSLV2-EXPORT-CIPHERS`). From all that it assigns an **A+..F grade**. A service
without STARTTLS is straight **F / insecure**.

---

## STARTTLS command injection

**What it is.** STARTTLS begins as a **cleartext** conversation (the greeting, the `EHLO`,
the `STARTTLS` command itself) and only then switches to TLS. The rule is strict: as soon
as the server accepts `STARTTLS`, it **must discard** anything left in its input buffer
before the handshake (RFC 3207 for SMTP, RFC 2595/8314 for IMAP/POP3). A server with this
flaw **does not discard** it: it keeps those bytes and runs them **inside** the encrypted
session. So an on-path attacker can write `STARTTLS` followed, in the clear, by a command
of their own, and that command later runs as if it came from the authenticated client, over
the secure channel (CVE-2011-1575 and the whole 2021 plaintext-injection family).

**Why it matters.** It is a crack at the very boundary between cleartext and encryption: it
lets commands be spliced into the victim's authenticated session -- stealing credentials,
redirecting mail, tampering with the mailbox -- even though everything "looks" like TLS.

**How a problem shows up.** The tool **probes it actively** (only under `--active`): it opens
the conversation, sends `STARTTLS` with a **harmless** command (`NOOP`) appended -- never a
message, never reaching `DATA`: it audits, it does not attack -- completes the handshake, and
then, **without sending any command of its own**, listens. If the server answers, over TLS,
that `NOOP` slipped in before encryption, it did not flush its buffer: vulnerable
(`STARTTLS-INJECTION`, **high**). The fix is to upgrade the mail server; a fixed one discards
anything received between the `STARTTLS` command and the handshake.

---

## Hardening the TLS handshake

**What it is.** Beyond the version and the suite, a TLS handshake carries a set of
**extensions and protections** that harden the connection against specific attacks.
They are not "TLS on/off" but the small reinforcements that separate a correct TLS
from a robust one. The ones the tool checks, by probing the handshake (over STARTTLS
too):

- **Secure renegotiation** (RFC 5746): without it, a server that renegotiates is open
  to the CVE-2009-3555 plaintext injection. → `TLS-INSECURE-RENEGOTIATION`.
- **Extended Master Secret** (RFC 7627): binds the master secret to the whole
  handshake, closing the Triple Handshake attack. → `TLS-NO-EXTENDED-MASTER-SECRET`.
- **Encrypt-then-MAC** (RFC 7366): on CBC suites, encrypts before authenticating and
  avoids the **Lucky13** padding oracle. → `TLS-NO-ENCRYPT-THEN-MAC`.
- **TLS compression** (CRIME): when on, an attacker can recover secrets by watching the
  compressed size. → `TLS-COMPRESSION` (high).
- **Downgrade protection**: the **fallback SCSV** (RFC 7507) and the TLS 1.3
  **downgrade sentinel** (RFC 8446) stop an attacker forcing an older version. →
  `TLS-NO-FALLBACK-SCSV`, `TLS-NO-DOWNGRADE-SENTINEL`.
- **Server cipher preference**: the server's order should win, not the client's, so the
  connection cannot be pulled to the weakest suite. → `TLS-NO-CIPHER-PREFERENCE`.
- **GREASE tolerance** (RFC 8701): it should ignore unknown values, a sign of a stack
  that will not break as TLS grows. → `TLS-GREASE-INTOLERANT`.
- **0-RTT / early data** (TLS 1.3): speeds up reconnection but allows the initial
  request to be **replayed**; it should be **disabled** unless everything sent in 0-RTT
  is idempotent. → `TLS-0RTT-ENABLED`.

**Why it matters.** Each closes a real, published attack. A server can offer TLS 1.3
and still carry one of these weaknesses in its 1.2 suites.

**What the tool checks.** Each reinforcement is probed with a handshake that reads the
server's answer without completing the connection. It tells **"absent"** from **"not
measured"**: it warns only when the server confirms it is missing, never when it could
not be determined.

It also detects **mutual TLS (mTLS)**: whether the service **asks** for a client
certificate in the handshake and whether it **requires** one (refuses the handshake
without it). This is not a weakness -- it is a strong way to authenticate clients,
useful on the submission port (587) -- so it is recorded as data, without penalising
the grade.

---

## SPF — who may send mail as you

**What it is.** SPF (*Sender Policy Framework*, RFC 7208) is a **TXT** record in
your domain's DNS listing **which servers are allowed to send mail** as your
domain. It begins with `v=spf1` and ends with an `all` mechanism prefixed with a
sign that says what to do with anything that does not match:

- `-all` (**hard-fail**): reject any other sender. This is the correct one.
- `~all` (**soft-fail**): mark it as suspicious but let it through. Weak.
- `?all` (**neutral**) or `+all`: no protection. `+all` is a serious error.

**Why it matters.** Without SPF, anyone can send mail putting your domain as the
sender and the receiving server has no way to know it is fake. SPF gives it that
way: "only these servers speak for me".

**What a problem looks like.** Having no SPF; having it with `~all` or `?all` (it
does not reject impersonators); having **more than one** SPF record (a
misconfiguration — *permerror* — and none applies); or exceeding the **10 DNS
lookup limit** the standard imposes. That last one is among the most common and
most invisible failures: every `include`, `a`, `mx`, `ptr`, `exists` and `redirect`
counts, and the limit is **recursive** — your providers' `include:`s bring their
own — so a record that looked fine stops applying (*permerror*) the moment the total
passes 10, with nothing to warn you. Using the `ptr` mechanism also counts: it is
**deprecated** (RFC 7208 §5.5), slow, unreliable, and many receivers skip it (`SPF-PTR`).

**What the tool checks.** It reads the record, looks at the `all` qualifier, warns
if there are several records, flags the deprecated `ptr` mechanism, and — following
every `include` and `redirect` — **counts the recursive DNS lookups**: past 10 it
flags the `[>10 lookups]` that foreshadows the *permerror*. While following them it
also checks each `include`/`redirect` **points at a domain that does publish SPF**: if
the target resolves but has no record (a mistyped `include:`, or a provider that dropped
theirs), that is another *permerror*, flagged as `SPF-INCLUDE-BROKEN`. So is a **syntax
error anywhere in the record** or in one it pulls in (RFC 7208 §4.6): an unknown mechanism
(`ipv4:`), an `include` with no domain, an `ip4` prefix past /32, a second `redirect=`. A
receiver ignores the whole record, so the tool flags `SPF-PERMERROR` with the offending terms
and no profile counts that SPF as deployed. A lookup that gets no answer (SERVFAIL, a
timeout) is not "no SPF": it is `DNS-LOOKUP-FAILED`, nothing is suggested, and the domain
reads as not completely scanned.

A record can also **authorise everyone without saying `+all`**, and the tool flags that
as `SPF-PASS-ALL` (high) too, listing the terms responsible: a passing `ip4`/`ip6` range
wider than a /8 (IPv4) or a /16 (IPv6), such as `ip4:0.0.0.0/0`; an `a` or `mx` with
such a prefix length, such as `a/0`, `mx/0` or `a:host.example//0` (RFC 7208 §5.3 and §5.4
compare the sender under that prefix, so `a/0` passes any IPv4 sender as soon as the name
has one address); or an `include` of a record that itself passes everyone. Such a record
does not count as SPF for the conformance profiles either. Only what a receiver evaluates
counts: mechanisms **after the first `all`** are never reached (RFC 7208 §4.6.2), so they
neither raise `SPF-PASS-ALL` nor spend DNS lookups (§4.6.4), and the suggested record
drops them rather than moving them in front of the new `-all`.

---

## DKIM — the signature that proves the mail is yours

**What it is.** DKIM (*DomainKeys Identified Mail*, RFC 6376) makes your server
**cryptographically sign** every message it sends. The **public key** to verify
that signature is published in DNS, at a name with a **selector**:
`<selector>._domainkey.your-domain`. The receiving server recomputes the signature
with that public key: if it matches, it knows the mail **really comes from your
domain** and that **nobody tampered with it** on the way.

**Why it matters.** SPF says which server may send; DKIM goes further and proves
the content was not altered and the signature was put there by whoever holds the
domain's private key. It is the ground DMARC decides on.

**What a problem looks like.** Publishing no DKIM key; publishing a **revoked**
key (empty `p=`); using an **RSA key that is too short** (below 1024 bits RFC 8301
considers it insecure; 2048 is recommended today); or leaving the key in **testing
mode** (`t=y`, which tells the receiver to ignore signature failures, so the
signature is not actually enforced — `DKIM-TESTING`). Note: the selector
cannot be discovered from DNS alone — it travels in the header of signed mail — so
the tool **probes the most common selectors** of the major providers; finding none
does not prove you do not use DKIM, only that it is not in the usual list.

**What the tool checks.** It tries a list of common selectors, and from each key it
finds it reads the **algorithm** (RSA or Ed25519) and its **size**, and detects
revoked or testing keys. A **malformed** key (invalid base64, an Ed25519 key that is not
32 bytes, or an unreadable RSA key) is flagged `DKIM-INVALID`: it is unusable, so a
signature made with it cannot verify and the mail is effectively unsigned -- and it is
not mistaken for "no DKIM at all". It also looks at the `h=` tag (the hashes the key
allows): if it offers only **weak** hashes (`sha1`/`md5`) and no strong one, it warns
with `DKIM-WEAK-HASH` -- RFC 8301 forbids `rsa-sha1`, so a conforming verifier would
reject that signature and the mail would be effectively unsigned.

---

## DMARC — what to do when SPF or DKIM fail

**What it is.** DMARC (RFC 7489) is a TXT record at `_dmarc.your-domain` that
**ties SPF and DKIM together** and, above all, tells the receiving server **what
to do with mail that fails** those checks. Its key part is `p=`:

- `p=none`: do nothing, just **report to me** (monitoring mode).
- `p=quarantine`: send it to spam.
- `p=reject`: reject it outright. The strongest.

It also asks for reports (`rua=`) that reach you by mail with a summary of who is
sending in your name.

**Why it matters.** SPF and DKIM detect impersonation, but without DMARC the
receiving server does not know what to do with it, and you get no reports. DMARC
closes the loop: it detects **and acts**.

**What a problem looks like.** Having no DMARC (`DMARC-MISSING`); having **more than
one** record (a permerror: receivers then apply no DMARC, `DMARC-MULTIPLE`); publishing a
record with **no `p=` tag**, which is invalid and receivers discard (`DMARC-INVALID`), so
there is no protection at all despite publishing a record; having it
at `p=none`, which only monitors and **does not stop** fake mail (`DMARC-NONE`); applying
it to only part of the mail with `pct<100` (`DMARC-PARTIAL`, a gap spoofed mail slips
through); leaving subdomains unprotected with `sp=none` under an enforcing policy
(`DMARC-SUBDOMAIN-UNPROTECTED`); publishing no `rua=` report address
(`DMARC-NO-RUA`), so you cannot see who spoofs your domain or safely tighten the policy;
or pointing `rua=` at **another domain** (an external reporting service) that has **not
authorized** receiving them: RFC 7489 §7.1 requires that domain to publish a
`<your-domain>._report._dmarc.<destination>` record containing `v=DMARC1`, and without
it a compliant sender does not send the reports — so you believe you have reporting when
nothing actually arrives (`DMARC-EXTERNAL-RUA-UNAUTHORIZED`).

**What the tool checks.** It reads the `p=` policy, the subdomain policy `sp=`, the
`pct=` percentage, the alignment modes and the report destinations, warns on each of
those weaknesses, and for each `rua=` on an external domain checks in DNS that the
domain has published the RFC 7489 §7.1 authorization. (With no public-suffix list,
"same domain" is approximated by the subdomain relationship.) It also checks each
`rua=` **scheme**: if it is neither `mailto:` nor `https:` the reports cannot be
delivered -- and an `http://` one would go in the clear -- so it warns with
`DMARC-RUA-INVALID`.

---

## DNSSEC — the signature that makes your DNS records trustworthy

**What it is.** Everything above that lives in DNS -- SPF, DKIM, DMARC, MTA-STS, and
above all DANE -- rests on one assumption: that DNS answers are authentic. By default
they are **not**: DNS is unsigned, and an on-path attacker can **forge** any record.
**DNSSEC** cryptographically signs the zone with a chain of trust up to the IANA
**root**, so a resolver can verify that a record is genuine and untampered.

**Why it matters.** It is the **foundation** of the other DNS layers. Without DNSSEC,
your SPF, DKIM, DMARC and MTA-STS are forgeable, and **DANE cannot be used at all**
(its TLSA fingerprint only counts when signed). Signing the zone turns all those
records from "data you must trust" into "data you can verify".

**What a problem looks like.** The domain's zone is **not signed** with DNSSEC; or it is
signed but with **weak crypto** — a **deprecated algorithm** (RSASHA1, RSAMD5 or DSA —
RFC 8624) or an **RSA key under 2048 bits** (even with a modern hash) — which leaves
DNSSEC (and the DANE that rests on it) only as strong as SHA-1/MD5 or a factorable key.

**What the tool checks.** It **validates the domain's DNSSEC chain to the root itself**
(authenticating its MX RRset). When it does not validate it tells two cases apart: if the
parent publishes **no DS**, the zone is simply unsigned (`DNSSEC-UNSIGNED`); but if a **DS
is present** and the chain still fails to validate (a missing or mismatched DNSKEY, or an
expired signature), DNSSEC is **broken** (`DNSSEC-BROKEN`, **high**): every validating
resolver returns SERVFAIL, so the domain **stops resolving** for them and mail cannot be
delivered -- far worse than being unsigned. If it validates but with a deprecated algorithm
it warns with `DNSSEC-WEAK-ALGORITHM`; and if the parent's DS uses **only** a SHA-1 digest
(no SHA-256), with `DNSSEC-WEAK-DS-DIGEST` (medium: RFC 8624 §3.3 says a SHA-1 DS must
**not** be published). And when it **cannot tell** —a DS or DNSKEY query unanswered, root
keys that do not match the run's anchor (an internal zone under its own anchor) or an
algorithm the validator does not implement, such as Ed448— it claims neither "broken" nor
"unsigned": it says so with `DNSSEC-UNVERIFIED` (informational, RFC 4035 §4.3 and §5.2),
and nothing that rests on DNSSEC (DANE, an authentic CAA) is taken as proven. An answer
synthesised from a **wildcard** counts only with the NSEC or NSEC3 proof that the exact name
does not exist (RFC 4035 §5.3.4, RFC 5155 §8.8): without it, a wildcard signature replayed
for a name that does exist would pass for that name's own. And an **Opt-Out** NSEC3 over the
next closer name does not prove a TLSA is missing: an unsigned delegation may lie beneath
(RFC 5155 §6 and §8.3), so that absence does not count as authenticated. The same
validation is what underpins DANE and CAA below; the CAA that counts is the host's or,
failing that, the closest ancestor's that publishes one (RFC 8659 §3).

---

## DANE — pinning the server's certificate with DNSSEC

**What it is.** STARTTLS has a weakness: an attacker in the middle can **strip it**
(a *downgrade* attack), and the sending server, not seeing STARTTLS, delivers the
mail in the clear believing there was no choice. **DANE** (RFC 7672 for mail, over
RFC 6698) prevents this by publishing in DNS, in a **TLSA** record signed with
**DNSSEC**, a **fingerprint of the certificate** the mail server must present.
Because it is DNSSEC-signed, it cannot be forged: the sending server knows in
advance that there **must** be TLS and with **this** certificate.

**Why it matters.** It turns encryption from "if possible" into "mandatory and
authenticated". It is the defence against STARTTLS downgrade.

**What a problem looks like.** Publishing no TLSA (no DANE); publishing it
**without DNSSEC**, in which case the fingerprint is forgeable and cannot be trusted
(`DANE-NOT-DNSSEC`); a fingerprint that does **not match** the certificate the server
presents (`DANE-MISMATCH`), a serious fault: a sender that enforces DANE will not
deliver to you; or — the very downgrade DANE was meant to stop — a TLSA record that is
published and signed while the service offers **no usable TLS** (STARTTLS stripped or
refused, the handshake failed, or the port does not even answer): a peer that enforces
DANE cannot connect, and dropping to cleartext is exactly the attack DANE exists to
prevent (`DANE-TLS-UNAVAILABLE`). This holds for **any** port with a TLSA record, and
hits the STARTTLS client ports hardest (submission 587, IMAP 143, POP3 110), where the
downgrade is easiest.

There is also the question of **what kind of pin** you publish. A TLSA record carries a
*certificate usage* field: `DANE-EE(3)` and `DANE-TA(2)` pin the server's certificate or
its anchor directly, whereas `PKIX-EE(1)` and `PKIX-TA(0)` additionally require the chain
to validate against a public CA. For server-to-server mail (SMTP on port 25), RFC 7672
§3.1.3 says those last two **should not be used**: the sending server authenticates
opportunistically and has no reliable public-CA trust path to an MX hostname, so the PKIX
requirement adds no security and can make delivery fail. The tool therefore warns with
`DANE-TLSA-PKIX-USAGE` (**low**) when an MX publishes a TLSA record with usage 0 or 1; the
fix is to use `DANE-EE(3)` or `DANE-TA(2)`.

And a minor matter of form: a TLSA record's *matching type* can be a **SHA-256 digest**
(the recommended choice) or the **whole certificate** (`Full(0)`). Publishing the full
certificate bloats the DNS response for no security gain and forces the TLSA to be reissued
on every renewal, so RFC 7671 §3.1.2 recommends against it; the tool notes it with
`DANE-TLSA-FULL-MATCH` (**informational**).

**What the tool checks.** It queries each service's TLSA record (at
`_<port>._tcp.<host>`, so it covers the MX and also submission/IMAP/POP3), **validates
the DNSSEC signature to the root** itself (it does not trust a third-party resolver's
AD bit), checks that the fingerprint matches the certificate the server actually
presents, and warns on a fingerprint that is unsigned, mismatched, or published for a
service that never offered TLS.

---

## CAA — which authorities may issue your certificate

**What it is.** Where DANE pins **which** certificate, CAA (*Certification Authority
Authorization*, RFC 8659) pins **who** may issue it. It is a **CAA** record in the
host's DNS listing the certificate authorities (CAs) allowed to issue certificates
for that name: `issue` for ordinary certificates, `issuewild` for wildcards
(`*.domain`). A standards-compliant CA checks CAA before issuing and refuses if it is
not on the list.

**Why it matters.** Without CAA, **any** public CA can issue a valid certificate for
your domain — someone need only trick one — and that certificate would work to
impersonate your mail server. CAA narrows that surface to the CAs you choose. An
**empty** `issue` value (`issue ";"`) forbids issuance entirely. But it is only
trustworthy when the record is **DNSSEC**-signed: otherwise an attacker can strip it
at issuance time and the restriction is worthless.

**What a problem looks like.** Not signing CAA with DNSSEC (it is evadable); or —
worst — the certificate the server presents **contradicting** CAA: the policy forbids
issuance yet a certificate exists, a sign of possible **mis-issuance** or of a policy
tightened after the certificate was issued.

**What the tool checks.** It reads the host's CAA, **validates its DNSSEC to the
root**, and cross-references it with the served certificate: it warns with
`CAA-NOT-DNSSEC` if the policy is unsigned, and with
`CAA-FORBIDS-ISSUANCE`/`CAA-FORBIDS-WILDCARD` if an authentic CAA forbids the very
certificate (or wildcard) being presented.

---

## OCSP stapling — proving in the handshake that the certificate is still valid

**What it is.** A certificate can be **revoked** before it expires (for instance if
its key leaks). To find out, a client would have to ask the CA's **OCSP** responder
on every connection -- slow, and a privacy leak. **OCSP stapling** (RFC 6066) turns
this around: the **server** periodically asks the CA for a signed OCSP response and
**attaches** ("staples") it to the certificate during the TLS handshake. The client
validates it without ever talking to the CA. A certificate can also carry the
**must-staple** extension, which tells the client "always require a staple from me;
reject the connection if it is missing".

**Why it matters.** Without stapling, revocation checking is fragile: many clients
skip it ("soft-fail") when OCSP is slow or down, so a stolen, revoked certificate is
still accepted. Stapling makes the check reliable and cheap. And a **must-staple**
certificate served **without** a staple is broken: conformant clients reject the
connection.

**What a problem looks like.** Stapling a response that does **not** validate (bad or
stale signature), or -- worse -- the server **not** stapling for a must-staple
certificate. A staple that says **revoked** is simply a revoked certificate.

**What the tool checks.** It offers `status_request` in the handshake (over STARTTLS
too) and, if the server staples a response, **validates its signature and freshness**
against the issuer -- with no network, from what already arrived. It warns with
`OCSP-STAPLE-INVALID` when it does not validate, `OCSP-MUST-STAPLE-VIOLATED` when a
must-staple certificate does not staple, and treats a `revoked` staple as a revoked
certificate (penalising the grade like OCSP/CRL revocation does).

---

## MTA-STS — requiring TLS with a published policy

**What it is.** MTA-STS (RFC 8461) solves the same problem as DANE — stopping TLS
from being stripped — but **without needing DNSSEC**, which many domains do not
deploy. It has two parts: a TXT record at `_mta-sts.your-domain` announcing that a
policy exists, and the **policy itself**, served over **HTTPS** at
`https://mta-sts.your-domain/.well-known/mta-sts.txt`. That the policy is served
over HTTPS is exactly what makes it hard to forge — but only if the **certificate** for
`mta-sts.your-domain` is valid and trusted: a sender discards a policy it cannot
authenticate. The policy states the `mode`:

- `enforce`: **requires** valid TLS; if there is none, it does not deliver.
- `testing`: only reports failures, does not block.
- `none`: withdrawn.

**Why it matters.** It is the practical alternative to DANE for most domains.
Without one of the two (DANE or MTA-STS), incoming mail encryption is
"opportunistic" and can be downgraded.

**What a problem looks like.** Publishing no MTA-STS; publishing **more than one**
`v=STSv1` record, which makes a sender assume there is no policy at all (RFC 8461 3.1),
so it protects nothing (`MTASTS-MULTIPLE`); publishing the TXT but the
policy **cannot be fetched** (a broken HTTPS setup); the **certificate** for
`mta-sts.your-domain` failing to validate (expired, untrusted, self-signed or the wrong
name), in which case a sender discards the policy and MTA-STS silently protects nothing
(`MTASTS-POLICY-CERT-INVALID`); publishing a **malformed** policy that is missing a
required field (`version: STSv1`, a valid `mode`, a positive `max_age`, or an `mx` when
the mode applies TLS), or a TXT record with no valid `id`, which a conforming sender
discards (RFC 8461 3.1, 3.2), leaving the
domain unprotected (`MTASTS-INVALID`); having it at `testing`/`none`, which requires nothing;
with a **very short** `max_age` (`MTASTS-SHORT-MAXAGE`), which makes senders cache it
only briefly and easier to strip (the RFC recommends at least two weeks); or an `mx` set
that does **not cover** a real MX host (`MTASTS-MX-MISMATCH`), a self-inflicted denial of
service: a sender that enforces MTA-STS refuses to deliver to that MX.

**What the tool checks.** It reads the TXT and, if present, **fetches the policy
over HTTPS** (served as `text/plain`, which a sender should check, RFC 8461 §3.2: with any
other type it discards it, and `MTASTS-UNREACHABLE` says why) and checks the `mode`, the
authorised `mx` and the `max_age`; it also
**validates the certificate** of the `mta-sts.` endpoint against the system trust store
and the host name (RFC 8461 3.3), warning if it is not valid. What did not answer is not a
defect: a policy fetch or a certificate retrieval that times out, is cut or meets a server that
accepts and stays silent gives neither `MTASTS-UNREACHABLE` nor `MTASTS-POLICY-CERT-INVALID`,
but a query without an answer (`DNS-LOOKUP-FAILED` or `DOMAIN-LOOKUP-FAILED`): the domain reads
as incomplete, the policy neither protects nor fails to, and STARTTLS-STRIPPABLE is not
asserted. The same when the certificate was not checked (`--no-trust`).

---

## TLS-RPT — finding out about TLS failures

**What it is.** TLS-RPT (RFC 8460) is a TXT record at `_smtp._tls.your-domain` that
asks the servers sending you mail to send you a **report** when they cannot deliver
over TLS (because the certificate is bad, because it was downgraded, etc.).

**Why it matters.** DANE and MTA-STS **block** insecure deliveries; TLS-RPT makes
it **visible** to you that this is happening, so you do not fail in silence. It is
the feedback loop that keeps the other two layers maintainable.

**What the tool checks.** It looks at whether the record exists and where it asks
reports to be sent; it warns (`TLSRPT-NO-RUA`) if the record exists but names **no
`rua=` destination**, so it does nothing; (`TLSRPT-RUA-INVALID`) if a `rua=` uses
neither `mailto:` nor `https:` -- the reports could not be delivered, and an `http://`
one would carry them in the clear (RFC 8460 §3); and (`TLSRPT-MULTIPLE`) if there is
**more than one** `v=TLSRPTv1` record, which makes senders assume no TLS-RPT at all (RFC 8460 §3).

---

## BIMI — your logo next to the mail, but only if you authenticate

**What it is.** BIMI (*Brand Indicators for Message Identification*) is a TXT record
at `default._bimi.your-domain` that points to a logo (`l=`, an SVG in a very
specific profile) and, optionally, to a **brand certificate** or VMC (`a=`, a
*Verified Mark Certificate* that attests the logo really is yours). Mailboxes that
support it show that logo next to your messages.

**Why it matters.** BIMI is **not a transport control** like the ones above: it
encrypts nothing and blocks nothing. It is an incentive. Its entry condition is that
the domain have an **enforced DMARC** (`p=quarantine` or `p=reject`): a mailbox
shows the logo only when the message passed authentication *and* the policy says to
act on what fails. So publishing BIMI is, in practice, a signal that someone already
took SPF, DKIM and DMARC seriously — and publishing it **without** that enforced
DMARC is pointless: the logo will not appear.

**What the tool checks.** It reads the record, extracts the logo URL (`l=`) and the
VMC URL (`a=`) if present, and — the important part — warns with `BIMI-INEFFECTIVE`
when BIMI is published but the domain's DMARC is not at `quarantine` or `reject`: a
record that will never do anything. It also warns with `BIMI-NO-VMC` when there is a
logo but **no VMC** (`a=`), since some mailboxes (such as Gmail) require the VMC to
show it. And with `BIMI-INSECURE-URL` when the logo or VMC URL is **not `https`**: the
BIMI specification requires `https` for `l=` and `a=`, and fetching the logo or the
certificate in the clear lets an on-path attacker swap them.

---

## FCrDNS — your server's reverse DNS, confirmed

**What it is.** FCrDNS (Forward-Confirmed reverse DNS) is a two-step check on your
mail server's IP address. First you look up the **PTR** record of the IP (the
*reverse* DNS: from `203.0.113.10` to a name such as `mx.your-domain`); then you
resolve that name forward and confirm it points **back** to the same IP. When both
addresses match, the IP is "forward-confirmed".

**Why it matters.** It is not a record you publish in your zone like SPF or DMARC:
it is a property of the IP you send from. Almost every server that receives mail
checks it on the connecting IP, because botnets and compromised hosts rarely have a
correct PTR. An IP with **no PTR**, or with a PTR that does **not** resolve back to
it, is one of the most widely used spam signals: your legitimate mail ends up
greylisted or rejected even when SPF, DKIM and DMARC are perfect. The PTR is set by
whoever controls the IP -- your hosting provider -- not the domain's registrar,
which is why it is so often forgotten.

**What a problem looks like.** The MX host resolves to an IP with no PTR, or whose
PTR points to a generic provider name that resolves to a different IP (or to none).

**What the tool checks.** For **each MX host** of the domain it resolves the A/AAAA
addresses, looks up the PTR of each, and checks it resolves back to the same
address. It warns with `FCRDNS-NO-PTR` (no reverse DNS), `FCRDNS-MISMATCH` (a PTR
that is not confirmed), `MX-NO-ADDRESS` (the MX host does not even resolve) and
`MX-PRIVATE-IP` (the MX host **does** resolve, but to an **internal** address -- RFC
1918, loopback or link-local -- unreachable from the internet, unless it is an
internal-only domain). It also checks that each MX record **names a host, not an IP**
(`MX-IP-LITERAL`, invalid
per RFC 5321 5.1). And if the domain publishes a **null MX** (a single `MX 0 .`, RFC
7505) it reports `MX-NULL`: that record declares the domain **receives no mail**, so
there is nothing to probe; a non-receiving domain should still lock its name against
spoofing with SPF `-all` and DMARC `p=reject`. Finally, it checks that each MX **names a
canonical host, not an alias** (`MX-POINTS-TO-CNAME`): RFC 2181 §10.3 forbids an MX value
from being a CNAME — some senders mishandle it and, above all, it breaks DANE, whose TLSA
record is anchored on the exchanger's own name.

---

## SRV records — how clients discover your servers

**What it is.** Rather than being configured by hand, a mail client can **discover**
its submission or mailbox server by asking DNS for SRV records (RFC 6186):
`_submission._tcp`, `_imap._tcp`, `_pop3._tcp` for the cleartext variants, and
`_submissions._tcp`, `_imaps._tcp`, `_pop3s._tcp` for the **implicit-TLS** ones
(ports 465/993/995, encrypted from the first byte).

**Why it matters.** RFC 8314 — the same one that prefers implicit TLS over STARTTLS —
recommends in §3.3 advertising **only** the implicit-TLS variants and publishing the
cleartext ones pointed at the root (`.`), the "no such service" marker. Advertising
`_imap._tcp` or `_submission._tcp` invites a client to connect on a cleartext port and
attempt STARTTLS — exactly the step an attacker can strip with a downgrade.

**What a problem looks like.** The domain publishes cleartext-service SRV records with
a real target (a hostname, not `.`).

**What the tool checks.** It queries the three cleartext SRV names for the domain and,
if any resolves to a real target, reports `SRV-CLEARTEXT-ADVERTISED` (informational):
advertise the implicit-TLS variants and point the cleartext ones at `.`. A root target
(`.`) reads as "no service" and is **not** flagged.

**These SRV records also drive discovery.** When auditing a **domain**, the tool does
not stop at the MX (inbound, server-to-server mail on port 25): it reads all six RFC
6186 SRV records — the implicit-TLS ones included — to find the **client** services
(submission, IMAP, POP3) the domain advertises, with their host and port, and audits
those too: TLS grade, certificate and **DANE**. A domain report then covers both inbound
mail and user access, without pinning each host by hand. (If the domain publishes no
such SRV records, there is nothing to discover.)

---

## Client autoconfig — automatic provisioning

**What it is.** So the user need not type in servers and ports, mail clients
**autoconfigure** themselves: from just an e-mail address they download a small XML
document that tells them which servers to use, on which ports, with which encryption
and which authentication method. Thunderbird looks for it at
`https://autoconfig.<domain>/mail/config-v1.1.xml` (and at
`https://<domain>/.well-known/autoconfig/…`); Outlook uses an equivalent mechanism,
*autodiscover*.

**Why it matters.** That document is fetched **before the user has any credentials**,
so the client trusts it blindly. Served over an **unauthenticated** channel — plain
HTTP — an on-path attacker can substitute one that points the client at
**attacker-controlled servers** or tells it to authenticate **in the clear**: the
moment the user types their password, it goes to the attacker. It is credential theft
that happens with nothing to warn the user.

**What a problem looks like.** `autoconfig.<domain>` answers the config document over
**HTTP** (port 80, no TLS), not only over HTTPS.

**What the tool checks.** If `autoconfig.<domain>` resolves, it makes a **passive** `GET`
(no credentials) of the document over plain HTTP; if a recognisable autoconfig comes
back, it reports `AUTOCONFIG-CLEARTEXT`. The fix is to serve autoconfig **only over
HTTPS** with a valid certificate and stop answering it over HTTP.

**And even over HTTPS: what the config advertises.** A document served correctly over
HTTPS can still **provision cleartext**. Each server it describes carries a `socketType`:
`SSL` (implicit TLS), `STARTTLS` or `plain`. If it declares `plain`, it is telling the
client to connect with **no encryption at all**, and credentials and mail travel in the
clear on **every** connection, however well the configuration itself was delivered. The
tool downloads the config over HTTPS — trying **both places** clients use: the
`autoconfig.<domain>` subdomain and the `/.well-known/autoconfig/` path on the domain
itself (nowadays the more common one) — and, if any `socketType` is `plain`, reports
`AUTOCONFIG-PLAIN-SOCKET`. The fix is to advertise only `SSL` or `STARTTLS`, never
`plain`.

**And Microsoft's equivalent: *autodiscover*.** Outlook discovers the configuration at
`https://autodiscover.<domain>/autodiscover/autodiscover.xml`, but when it does not find
it there it tries the `http://` version and **follows whatever redirect it receives**.
That plain-HTTP hop is a standard Microsoft method, but a **forgeable** one: an on-path
attacker can answer the redirect with a server of their own and keep the credentials
Outlook then sends. The tool makes a passive `GET` (no credentials, no `POST`) that
reads only the **status line**; if `autodiscover.<domain>` answers with a redirect, it
reports `AUTODISCOVER-HTTP-REDIRECT` (**informational**, because the method is
legitimate and very widely used). Prefer the HTTPS endpoint or the SRV method
(`_autodiscover._tcp`) and avoid relying on the plain-HTTP redirect.

But **that SRV method has to be published correctly too**: Outlook looks up
`_autodiscover._tcp.<domain>`, gets a `target:port`, and connects there, and Microsoft
requires that target to serve **HTTPS on port 443**. If the SRV advertises **port 80**,
it steers the provisioning exchange to cleartext HTTP — the same risk as the redirect,
now baked into the record itself — so the tool reports `AUTODISCOVER-SRV-CLEARTEXT`
(**low**). The fix is to point the SRV at an HTTPS host on port 443.

---

## SMTP server hygiene

**What it is.** Beyond encryption and DNS, the **SMTP conversation** itself reveals
classic misconfigurations. The tool looks at three:

- **Open relay:** a server that accepts mail from an external sender to an external
  recipient becomes a **spam cannon** in your domain's name. The probe does
  `MAIL FROM`/`RCPT TO` between two reserved domains (RFC 2606) and **never sends
  DATA** -- nothing is relayed; if the `RCPT` is accepted, it is an open relay. →
  `OPEN-RELAY` (critical).
- **Authentication in the clear:** if the service offers to authenticate credentials
  **before** STARTTLS, a client can send username and password over an unencrypted
  connection -- exactly what STARTTLS prevents. Each protocol shows it differently: SMTP
  by advertising `AUTH` (RFC 3207/8314), IMAP by **not** advertising `LOGINDISABLED`
  (RFC 2595, so it accepts a cleartext `LOGIN`), POP3 by offering `USER`/`SASL` before
  `STLS`. → `SMTP-AUTH-CLEARTEXT`, `IMAP-CLEARTEXT-LOGIN`, `POP3-CLEARTEXT-LOGIN`.
- **Deprecated SASL mechanism**: even over TLS, advertising `CRAM-MD5` or `DIGEST-MD5` is a
  problem: they use MD5 and force the server to store credentials in a **recoverable** form, so
  a mailstore breach exposes them (RFC 8314 recommends `PLAIN` over TLS or `SCRAM-SHA-256`).
  The mechanisms are read before TLS and **inside it too** (after STARTTLS and on 465/993/995,
  with `EHLO`, `CAPABILITY` or `CAPA`): a server with `smtpd_tls_auth_only` or Dovecot's
  defaults announces them only there, and hiding them behind TLS does not stop their use. →
  `WEAK-SASL-MECHANISM`.
- **User enumeration** (`VRFY`/`EXPN`): if the server **confirms** addresses with
  `VRFY` or expands lists with `EXPN`, an attacker can harvest valid recipients for
  spear-phishing. A hardened server answers `252`/`502`. → `SMTP-VRFY-ENABLED`,
  `SMTP-EXPN-ENABLED`.

**Why it matters.** These are the server's own configuration faults, not the
encryption's or the DNS's: a server with flawless TLS can still be an open relay or
leak its users.

**What the tool checks.** **AUTH in the clear** is read from the EHLO capabilities
already captured (passive). The **open relay** and the **VRFY/EXPN enumeration** speak
SMTP commands to the server, so they are **active** probes -- only with `--active`, and
only against SMTP services.

---

## How it all comes together in the grade

The tool separates two levels:

- **Per service** (each MX server on its port): it grades the **transport** with an
  **A+..F** letter, from what it offers (protocols, suites, groups, signatures and
  certificate), with **caps**: anything insecure, an invalid certificate, or **the
  absence of STARTTLS** drops the grade to F. It adds any **known vulnerabilities**
  it detects.
- **Per domain**: it turns the **policy** weaknesses (SPF, DKIM, DMARC, MTA-STS,
  TLS-RPT) into a list of **findings**, each with its severity.

So at a glance you know both whether the **channel** is encrypted and authenticated
and whether the **domain** is protected against impersonation — the two halves of
mail security. Exactly how each grade comes out, with every cap and computed examples,
is in [scoring and grades](politica-puntuacion.md).
