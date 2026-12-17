"""Findings from a domain's published mail policy: SPF, DKIM, DMARC, MTA-STS, TLS-RPT, BIMI.

These are the domain-level checks -- pure functions over the parsed :class:`DomainPolicies`,
with no network I/O and no effect on any single service's transport grade. They are kept
apart from the endpoint grading in :mod:`assessment` so each module stays cohesive: that one
turns what a service presents into a grade, this one turns what the domain publishes into
findings. The scanner calls :func:`assess_policies` once per domain.
"""

from __future__ import annotations

import time
from typing import List, Optional, Tuple

from . import domain_findings
from . import mtasts as mtasts_module
from . import spf as spf_module
from .i18n import DEFAULT_LANGUAGE, Translator
from .messages import MESSAGES
from .models import (
    DmarcPolicy,
    DomainPolicies,
    EndpointResult,
    Finding,
    MailTargetResult,
    Recommendation,
    Severity,
    SpfPolicy,
)
from .names import hostname_problem
from .remediation import finding_text, make_finding

#: Below this MTA-STS max_age (one week) the caching window is too short (RFC 8461 3.1).
_MTASTS_MIN_MAX_AGE = 604800

#: DKIM ``h=`` hash algorithms: RFC 8301 forbids rsa-sha1, so a key that offers only these
#: and none of the strong ones is effectively unusable by a conforming verifier.
_WEAK_DKIM_HASHES = frozenset({"sha1", "md5"})
_STRONG_DKIM_HASHES = frozenset({"sha256", "sha512"})


def _translator(t: Optional[Translator]) -> Translator:
    """The run's translator, or English for a caller with no language in hand."""
    return t if t is not None else Translator(DEFAULT_LANGUAGE, MESSAGES)


def lookup_failed(policy: object) -> bool:
    """Whether a published-policy lookup (SPF, DMARC, MTA-STS, TLS-RPT, BIMI) failed: no
    record read and an error recorded. Then nothing is known about the record -- it is not
    missing (RFC 7208 4.4: a temperror, not none)."""
    return (policy is not None and not getattr(policy, "present", False)
            and getattr(policy, "error", None) is not None)


def target_not_scanned(result: MailTargetResult) -> bool:
    """Whether nothing of a target could be scanned: none of its services answered and no
    record of its domain was read (a bare host:port has none to read) -- and something says
    so (the target's error, or services that did not answer). Then it is judged against no
    standard and every format says it as not scanned (rules 26, 33 and 41)."""
    policies = result.policies
    nothing_read = policies is None or (not policies.dkim and all(
        policy is None or lookup_failed(policy)
        for policy in (policies.spf, policies.dmarc, policies.tlsrpt, policies.mtasts,
                       policies.bimi)))
    return (nothing_read and not any(endpoint.reachable for endpoint in result.endpoints)
            and bool(result.error or result.endpoints))


def policy_lookup_failures(policies: Optional[DomainPolicies]) -> List[str]:
    """The domain's policy lookups that failed, each as ``RECORD (name): error``."""
    if policies is None:
        return []
    failed = [f"{label}: {getattr(policy, 'error', '')}" for label, policy in (
        ("SPF (TXT)", policies.spf), ("DMARC (TXT _dmarc)", policies.dmarc),
        ("MTA-STS (TXT _mta-sts)", policies.mtasts),
        ("TLS-RPT (TXT _smtp._tls)", policies.tlsrpt),
        ("BIMI (TXT default._bimi)", policies.bimi)) if lookup_failed(policy)]
    mtasts = policies.mtasts
    if mtasts is not None and mtasts.present and not mtasts.policy_fetched and (
            not mtasts.multiple_records and mtasts_module.fetch_undetermined(mtasts.error)):
        # The policy is published but its HTTPS fetch got no answer: it may be in enforce, so
        # it is not "unreachable" either -- not known (R5-02 of mail-BC).
        failed.append(f"MTA-STS policy (HTTPS /.well-known/mta-sts.txt): {mtasts.error}")
    if policies.spf is not None:
        # An include/redirect target that got no answer leaves the record a temperror (R4-03).
        for entry in policies.spf.lookup_errors:
            target, _, error = entry.partition(": ")
            failed.append(f"SPF include/redirect (TXT {target}): {error}")
    if not policies.dkim and policies.dkim_error is not None:
        failed.append(f"DKIM (TXT _domainkey): {policies.dkim_error}")
    return failed


def spf_unread(spf: Optional[SpfPolicy]) -> bool:
    """Whether what the SPF record decides could not be read: its own lookup failed, or the
    lookup of an ``include``/``redirect`` target did (a temperror, RFC 7208 5.2). Then the
    record is not evaluated -- not effective, not failing, not Neutral."""
    return lookup_failed(spf) or bool(spf is not None and spf.lookup_errors)


def _spf_findings(policies: DomainPolicies, t: Optional[Translator] = None) -> List[Finding]:
    spf = policies.spf
    if spf is None or lookup_failed(spf):
        return []
    if not spf.present:
        return [make_finding(t, "SPF-MISSING", Severity.MEDIUM)]
    found: List[Finding] = []
    if spf.multiple_records:
        found.append(make_finding(t, "SPF-MULTIPLE", Severity.MEDIUM))
    if spf_module.passes_everyone(spf):
        found.append(make_finding(t, "SPF-PASS-ALL", Severity.HIGH,
                                  items=list(spf.passes_everyone)))
    elif spf.all_qualifier == "?" or (spf.all_qualifier == "" and not spf.lookup_errors):
        # RFC 7208 4.7: with no all mechanism (and no redirect) check_host() returns Neutral,
        # exactly as if ?all were written -- so a missing all is neutral, not +all. An all that
        # could not be read (a redirect whose lookup failed) is not Neutral: not known (R4-03).
        found.append(make_finding(t, "SPF-NEUTRAL", Severity.LOW))
    elif spf.all_qualifier == "~":
        found.append(make_finding(t, "SPF-SOFTFAIL", Severity.LOW))
    if spf.exceeds_lookup_limit:
        found.append(make_finding(t, "SPF-LOOKUPS", Severity.MEDIUM))
    if spf.uses_ptr:
        found.append(make_finding(t, "SPF-PTR", Severity.LOW))
    if spf.broken_includes:
        found.append(make_finding(
            t, "SPF-INCLUDE-BROKEN", Severity.MEDIUM, names=", ".join(spf.broken_includes)))
    if spf.syntax_errors:
        found.append(make_finding(t, "SPF-PERMERROR", Severity.MEDIUM,
                                  items=list(spf.syntax_errors)))
    return found


def _invalid_rua_uris(uris: Tuple[str, ...]) -> List[str]:
    """Report URIs whose scheme is neither ``mailto:`` nor ``https:`` -- a destination that
    cannot receive reports, or (``http:``) receives them in the clear (RFC 7489 7.1, RFC 8460 3)."""
    return [uri for uri in uris if not uri.lower().startswith(("mailto:", "https:"))]


def _dmarc_findings(dmarc: DmarcPolicy, t: Optional[Translator] = None) -> List[Finding]:
    """Findings from a *present* DMARC record: a weak policy, a partial rollout, unprotected
    subdomains, or no aggregate reporting -- the depth beyond "is there a DMARC record"."""
    findings: List[Finding] = []
    if dmarc.multiple_records:
        findings.append(make_finding(t, "DMARC-MULTIPLE", Severity.MEDIUM))
    if dmarc.policy not in ("none", "quarantine", "reject"):
        # p= is required and must be one of none/quarantine/reject; a record with no p= tag, or
        # one whose p= is an unknown value (a typo like p=rejcet), is invalid and receivers apply
        # no DMARC to it (RFC 7489 6.6.3), so the domain gets no protection despite publishing a
        # record. The remaining findings assume a real policy, so stop here rather than report it.
        invalid_policy = make_finding(t, "DMARC-INVALID", Severity.MEDIUM, policy=dmarc.policy)
        if not dmarc.policy:
            invalid_policy.description = finding_text(t, "DMARC-INVALID", "description_no_p")
        findings.append(invalid_policy)
        return findings
    if dmarc.policy == "none":
        findings.append(make_finding(t, "DMARC-NONE", Severity.LOW))
    else:
        if dmarc.pct is not None and dmarc.pct < 100:
            findings.append(make_finding(
                t, "DMARC-PARTIAL", Severity.MEDIUM, pct=dmarc.pct, rest=100 - dmarc.pct))
        if dmarc.subdomain_policy == "none":
            findings.append(make_finding(
                t, "DMARC-SUBDOMAIN-UNPROTECTED", Severity.MEDIUM, policy=dmarc.policy))
    if not dmarc.rua:
        findings.append(make_finding(t, "DMARC-NO-RUA", Severity.LOW))
    else:
        invalid = _invalid_rua_uris(dmarc.rua)
        if invalid:
            findings.append(make_finding(
                t, "DMARC-RUA-INVALID", Severity.LOW, uris=", ".join(invalid)))
    return findings


def assess_policies(
    policies: DomainPolicies, t: Optional[Translator] = None, accepts_mail: bool = True,
) -> List[Finding]:
    """Domain-level findings from the published mail policy (SPF, DMARC, DKIM, MTA-STS).

    ``t`` is the run's translator, for each finding's remediation (English when not given).
    ``accepts_mail`` is False for a null-MX domain (RFC 7505): it receives no mail, so a missing
    MTA-STS or TLS-RPT -- both about inbound TLS -- is not a gap. What it does publish is still
    judged.
    """
    findings = _spf_findings(policies, t)

    dmarc = policies.dmarc
    if dmarc is not None and not lookup_failed(dmarc):
        if not dmarc.present:
            findings.append(make_finding(t, "DMARC-MISSING", Severity.MEDIUM))
        else:
            findings.extend(_dmarc_findings(dmarc, t))

    if not policies.dkim and policies.dkim_error is None:
        findings.append(make_finding(t, "DKIM-NONE", Severity.LOW))
    for key in policies.dkim:
        if key.error is not None:
            findings.append(make_finding(
                t, "DKIM-INVALID", Severity.MEDIUM, selector=key.selector,
                error=domain_findings.reason_text(key.error, t)))
            continue
        if key.revoked:
            findings.append(make_finding(
                t, "DKIM-REVOKED", Severity.MEDIUM, selector=key.selector))
        elif key.key_type == "RSA" and (key.key_bits or 0) < 1024:
            findings.append(make_finding(
                t, "DKIM-WEAK", Severity.MEDIUM, selector=key.selector, bits=key.key_bits))
        elif key.key_type == "RSA" and (key.key_bits or 0) < 2048:
            findings.append(make_finding(
                t, "DKIM-SHORT-KEY", Severity.LOW, selector=key.selector, bits=key.key_bits))
        if key.testing:
            findings.append(make_finding(
                t, "DKIM-TESTING", Severity.LOW, selector=key.selector))
        weak_hashes = [h for h in key.hash_algorithms if h in _WEAK_DKIM_HASHES]
        strong_hashes = [h for h in key.hash_algorithms if h in _STRONG_DKIM_HASHES]
        if not key.revoked and weak_hashes and not strong_hashes:
            findings.append(make_finding(
                t, "DKIM-WEAK-HASH", Severity.MEDIUM,
                selector=key.selector, hashes=", ".join(weak_hashes)))

    mtasts = policies.mtasts
    if mtasts is not None and not lookup_failed(mtasts):
        if not mtasts.present:
            if accepts_mail:
                findings.append(make_finding(t, "MTASTS-MISSING", Severity.LOW))
        elif mtasts.multiple_records:
            findings.append(make_finding(t, "MTASTS-MULTIPLE", Severity.MEDIUM))
        elif not mtasts.policy_fetched:
            if not mtasts_module.fetch_undetermined(mtasts.error):
                # The server's own answer (a refused connection, a TLS alert, an HTTP status):
                # no policy is served. A fetch that got no answer is DNS-LOOKUP-FAILED below.
                reason = (domain_findings.reason_text(mtasts.error, t) if mtasts.error
                          else _translator(t)("rep.val.unknown_reason"))
                findings.append(make_finding(
                    t, "MTASTS-UNREACHABLE", Severity.MEDIUM, reason=reason))
        elif not mtasts.valid:
            findings.append(make_finding(t, "MTASTS-INVALID", Severity.MEDIUM))
        elif mtasts.mode != "enforce":
            findings.append(make_finding(
                t, "MTASTS-NOT-ENFORCE", Severity.LOW, mode=mtasts.mode or "?"))
        elif mtasts.max_age is not None and mtasts.max_age < _MTASTS_MIN_MAX_AGE:
            findings.append(make_finding(
                t, "MTASTS-SHORT-MAXAGE", Severity.LOW, max_age=mtasts.max_age))

    tlsrpt = policies.tlsrpt
    if tlsrpt is not None and not lookup_failed(tlsrpt):
        if not tlsrpt.present:
            if accepts_mail:
                findings.append(make_finding(t, "TLSRPT-MISSING", Severity.INFO))
        elif tlsrpt.multiple_records:
            findings.append(make_finding(t, "TLSRPT-MULTIPLE", Severity.LOW))
        elif not tlsrpt.rua:
            findings.append(make_finding(t, "TLSRPT-NO-RUA", Severity.INFO))
        else:
            invalid = _invalid_rua_uris(tlsrpt.rua)
            if invalid:
                findings.append(make_finding(
                    t, "TLSRPT-RUA-INVALID", Severity.LOW, uris=", ".join(invalid)))

    bimi = policies.bimi
    if bimi is not None and bimi.present:
        dmarc = policies.dmarc
        if dmarc is None or dmarc.policy not in ("quarantine", "reject"):
            findings.append(make_finding(t, "BIMI-INEFFECTIVE", Severity.LOW))
        elif bimi.location and not bimi.authority:
            findings.append(make_finding(t, "BIMI-NO-VMC", Severity.INFO))
        insecure = [url for url in (bimi.location, bimi.authority)
                    if url and not url.lower().startswith("https://")]
        if insecure:
            findings.append(make_finding(
                t, "BIMI-INSECURE-URL", Severity.LOW, urls=", ".join(insecure)))
    failed = policy_lookup_failures(policies)
    if failed:
        findings.append(domain_findings.lookup_failed_finding("DNS-LOOKUP-FAILED", failed, t))
    return findings


# --------------------------------------------------------------------------- #
# The DNS records that close the domain findings
# --------------------------------------------------------------------------- #

#: Which findings each suggested record closes. A record is only suggested when one of its
#: findings is present, so a domain with a sound policy gets no block at all.
_SPF_RECORD_FINDINGS = frozenset({"SPF-MISSING", "SPF-PASS-ALL", "SPF-NEUTRAL", "SPF-SOFTFAIL"})
_DMARC_RECORD_FINDINGS = frozenset({
    "DMARC-MISSING", "DMARC-NONE", "DMARC-INVALID", "DMARC-PARTIAL",
    "DMARC-SUBDOMAIN-UNPROTECTED", "DMARC-NO-RUA", "DMARC-MULTIPLE",
})
_MTASTS_RECORD_FINDINGS = frozenset({
    "MTASTS-MISSING", "MTASTS-MULTIPLE", "MTASTS-UNREACHABLE", "MTASTS-INVALID",
    "MTASTS-NOT-ENFORCE", "MTASTS-SHORT-MAXAGE", "MTASTS-MX-MISMATCH",
})
_TLSRPT_RECORD_FINDINGS = frozenset({
    "TLSRPT-MISSING", "TLSRPT-MULTIPLE", "TLSRPT-NO-RUA", "TLSRPT-RUA-INVALID",
})
#: Endpoint-level DANE findings the domain's zone (not the server) closes.
_TLSA_FINDINGS = frozenset({"DANE-MISMATCH"})
_DNSSEC_FINDINGS = frozenset({"DANE-NOT-DNSSEC", "DNSSEC-UNSIGNED"})

#: RFC 8461 recommends caching the MTA-STS policy for at least two weeks.
_MTASTS_SUGGESTED_MAX_AGE = 1209600

#: The SPF record suggested when there is nothing worth keeping: the domain's own MX may send.
_SPF_MINIMAL = "v=spf1 mx -all"


def _spf_record(policies: Optional[DomainPolicies]) -> Tuple[Optional[str], str]:
    """The SPF record to publish, and the comment key that explains it.

    The record is the domain's own, term by term (C-03: a pattern over the whole string once
    turned ``include:_spf.firewall.example`` into ``_spf.firew.example``): the ``all``
    mechanism -- only a whole term -- becomes ``-all``, and the terms that authorise anybody
    (a range wider than /8 or /16, an include of a pass-all record) are dropped, except an
    ``a``/``mx`` with such a prefix length, which loses only the prefix (``a/0`` -> ``a``).
    Mechanisms after the first ``all`` are dropped too: no receiver evaluates them, and in
    front of the new ``-all`` they would. When nothing authorising a real sender is left,
    ``v=spf1 mx -all`` is suggested instead and the comment says so, since a bare ``-all``
    would forbid the domain's own mail. A record that hands its verdict to ``redirect=`` gets
    no line: an ``all`` added beside it would switch the redirect off (RFC 7208 6.1), so the
    target's record is the one to change.
    """
    spf = policies.spf if policies is not None else None
    if spf is None or not spf.present or not spf.record:
        return _SPF_MINIMAL, "rep.rec.dns_spf_new"
    terms = spf.record.split()
    body = terms[1:]
    if not spf.all_qualifier and any(term.lower().startswith("redirect=") for term in body):
        return None, "rep.rec.dns_spf_redirect"
    wide = set(spf.passes_everyone)
    live = spf_module.live_terms(spf.record)
    # A mechanism after the first 'all' is never evaluated; moved in front of the new '-all' it
    # would come alive ('~all ip4:0.0.0.0/0' must not become 'ip4:0.0.0.0/0 -all'). A modifier
    # there (exp=) still applies and stays.
    body = live + [term for term in body[len(live):]
                   if "=" in term and not term.lower().startswith("redirect=")]
    kept: List[str] = []
    for term in body:
        if term[1:].lower() == "all" or term.lower() == "all":
            continue
        if term in wide:
            # An 'a'/'mx' with a /0 still names a real sender: keep it at its own addresses
            # (a/0 -> a); a wide range or a pass-all include has nothing narrower to keep.
            narrow = spf_module.narrowed(term)
            if narrow is None or narrow in kept:
                continue
            term = narrow
        kept.append(term)
    if not any("=" not in term for term in kept):  # only modifiers (exp=...) are left
        return _SPF_MINIMAL, "rep.rec.dns_spf_nothing_left"
    return " ".join([terms[0], *kept, "-all"]), "rep.rec.dns_spf"


def _dmarc_record(domain: str, policies: Optional[DomainPolicies]) -> str:
    """An enforcing DMARC record built from what the domain already publishes: the policy
    raised to reject unless it already enforces, subdomains covered, pct dropped, the existing
    report address kept (or a conventional one), and the alignment tags carried over."""
    dmarc = policies.dmarc if policies is not None else None
    policy = dmarc.policy if dmarc is not None and dmarc.policy in ("quarantine", "reject") \
        else "reject"
    tags = [f"p={policy}"]
    subdomain = dmarc.subdomain_policy if dmarc is not None else ""
    if subdomain and subdomain != "none":
        tags.append(f"sp={subdomain}")
    elif subdomain == "none":
        tags.append("sp=reject")
    rua = [uri for uri in (dmarc.rua if dmarc is not None else ())
           if uri.lower().startswith(("mailto:", "https:"))]
    tags.append("rua=" + (",".join(rua) if rua else f"mailto:dmarc@{domain}"))
    if dmarc is not None and dmarc.adkim:
        tags.append(f"adkim={dmarc.adkim}")
    if dmarc is not None and dmarc.aspf:
        tags.append(f"aspf={dmarc.aspf}")
    return "v=DMARC1; " + "; ".join(tags)


def _mtasts_policy(result: MailTargetResult) -> str:
    """The MTA-STS policy file body: enforce, every real MX (the domain itself when it is its
    own exchanger), two weeks of caching."""
    # only exchangers that are host names: a name the zone owner filled with line breaks or
    # markup is the target's error (see scanner._resolve_hosts), not a line of the policy file
    exchangers = [record.exchange.rstrip(".").lower() for record in result.mx_records
                  if record.exchange and hostname_problem(record.exchange) is None]
    mtasts = result.policies.mtasts if result.policies is not None else None
    if not exchangers and mtasts is not None:
        exchangers = list(mtasts.mx)
    if not exchangers:
        exchangers = [result.target.host]
    lines = ["version: STSv1", "mode: enforce"]
    lines += [f"mx: {exchanger}" for exchanger in exchangers]
    lines.append(f"max_age: {_MTASTS_SUGGESTED_MAX_AGE}")
    return "\n".join(lines)


def _tlsrpt_record(domain: str, policies: Optional[DomainPolicies]) -> str:
    tlsrpt = policies.tlsrpt if policies is not None else None
    rua = [uri for uri in (tlsrpt.rua if tlsrpt is not None else ())
           if uri.lower().startswith(("mailto:", "https:"))]
    return "v=TLSRPTv1; rua=" + (",".join(rua) if rua else f"mailto:tls-reports@{domain}")


def tlsa_owner(endpoint: EndpointResult) -> str:
    """The owner name of a service's TLSA record: ``_<port>._tcp.<host>`` (RFC 7672 3.1).

    One place spells it, because two read it: the suggested record below, and the fleet
    remediation plan, which has to tell WHICH service a TLSA record closes the DANE finding
    of -- a domain with two mail exchangers gets one record each, and a plan that credited
    either record with both services' findings would count work that is not done.
    """
    return f"_{endpoint.port}._tcp.{endpoint.host}"


def build_dns_records(
    result: MailTargetResult, t: Optional[Translator] = None,
) -> List[Recommendation]:
    """The DNS records that close the domain's findings -- only for findings present.

    SPF, DMARC, MTA-STS (the TXT record, with the policy file in the comment) and TLS-RPT are
    built from what the domain already publishes, so they are a correction, not a template; a
    DANE mismatch on a service gets its TLSA owner with the digest recipe, and an unsigned zone
    the DNSSEC caveat. ``t`` translates the comments (English when not given).
    """
    tr = t if t is not None else Translator(DEFAULT_LANGUAGE, MESSAGES)
    domain = result.target.host
    finding_ids = {finding.id for finding in result.findings}
    endpoint_ids = {finding.id for endpoint in result.endpoints for finding in endpoint.findings}
    records: List[Recommendation] = []
    if finding_ids & _SPF_RECORD_FINDINGS:
        spf_record, spf_comment = _spf_record(result.policies)
        if spf_record is None:
            records.append(Recommendation("", "", tr(spf_comment)))
        else:
            records.append(Recommendation(
                f"{domain} TXT", f'"{spf_record}"', tr(spf_comment),
                closes=tuple(sorted(_SPF_RECORD_FINDINGS))))
    if finding_ids & _DMARC_RECORD_FINDINGS:
        records.append(Recommendation(
            f"_dmarc.{domain} TXT", f'"{_dmarc_record(domain, result.policies)}"',
            tr("rep.rec.dns_dmarc"), closes=tuple(sorted(_DMARC_RECORD_FINDINGS))))
    if finding_ids & _MTASTS_RECORD_FINDINGS:
        stamp = time.strftime("%Y%m%d%H%M%S", time.gmtime())
        records.append(Recommendation(
            f"_mta-sts.{domain} TXT", f'"v=STSv1; id={stamp}"',
            tr("rep.rec.dns_mtasts", domain=domain, policy=_mtasts_policy(result)),
            closes=tuple(sorted(_MTASTS_RECORD_FINDINGS))))
    if finding_ids & _TLSRPT_RECORD_FINDINGS:
        records.append(Recommendation(
            f"_smtp._tls.{domain} TXT", f'"{_tlsrpt_record(domain, result.policies)}"',
            tr("rep.rec.dns_tlsrpt"), closes=tuple(sorted(_TLSRPT_RECORD_FINDINGS))))
    for endpoint in result.endpoints:
        if any(finding.id in _TLSA_FINDINGS for finding in endpoint.findings):
            records.append(Recommendation(
                f"{tlsa_owner(endpoint)} TLSA", "3 1 1 <SPKI-SHA256>",
                tr("rep.rec.dns_tlsa"), closes=tuple(sorted(_TLSA_FINDINGS))))
    if (finding_ids | endpoint_ids) & _DNSSEC_FINDINGS:
        records.append(Recommendation("", "", tr("rep.rec.dns_dnssec"),
                                      closes=tuple(sorted(_DNSSEC_FINDINGS))))
    return records
