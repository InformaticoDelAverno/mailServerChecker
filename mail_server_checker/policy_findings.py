"""Findings from a domain's published mail policy: SPF, DKIM, DMARC, MTA-STS, TLS-RPT, BIMI.

These are the domain-level checks -- pure functions over the parsed :class:`DomainPolicies`,
with no network I/O and no effect on any single service's transport grade. They are kept
apart from the endpoint grading in :mod:`assessment` so each module stays cohesive: that one
turns what a service presents into a grade, this one turns what the domain publishes into
findings. The scanner calls :func:`assess_policies` once per domain.
"""

from __future__ import annotations

from typing import List, Tuple

from .models import DmarcPolicy, DomainPolicies, Finding, Severity

#: Below this MTA-STS max_age (one week) the caching window is too short (RFC 8461 3.1).
_MTASTS_MIN_MAX_AGE = 604800

#: DKIM ``h=`` hash algorithms: RFC 8301 forbids rsa-sha1, so a key that offers only these
#: and none of the strong ones is effectively unusable by a conforming verifier.
_WEAK_DKIM_HASHES = frozenset({"sha1", "md5"})
_STRONG_DKIM_HASHES = frozenset({"sha256", "sha512"})


def _spf_findings(policies: DomainPolicies) -> List[Finding]:
    spf = policies.spf
    if spf is None:
        return []
    if not spf.present:
        return [
            Finding(
                "SPF-MISSING", Severity.MEDIUM, "No SPF record",
                "The domain publishes no SPF record: any host can send mail as it.",
                remediation="Publish an SPF record ending in -all.",
            )
        ]
    found: List[Finding] = []
    if spf.multiple_records:
        found.append(
            Finding("SPF-MULTIPLE", Severity.MEDIUM, "Multiple SPF records",
                    "More than one SPF record is a permerror; senders cannot tell which applies.")
        )
    if spf.all_qualifier in ("+", ""):
        found.append(
            Finding("SPF-PASS-ALL", Severity.HIGH, "SPF authorises everything",
                    "The record ends in +all (or no all): it restricts no sender.")
        )
    elif spf.all_qualifier == "?":
        found.append(
            Finding("SPF-NEUTRAL", Severity.LOW, "SPF is neutral (?all)",
                    "?all neither authorises nor rejects, so it gives no protection.")
        )
    elif spf.all_qualifier == "~":
        found.append(
            Finding("SPF-SOFTFAIL", Severity.LOW, "SPF only soft-fails (~all)",
                    "~all soft-fails unauthorised senders; -all rejects them.")
        )
    if spf.exceeds_lookup_limit:
        found.append(
            Finding("SPF-LOOKUPS", Severity.MEDIUM, "SPF exceeds the DNS-lookup limit",
                    "Evaluating the record and every include/redirect it pulls in needs more "
                    "than the RFC 7208 limit of 10 DNS lookups, so SPF returns permerror and is "
                    "ignored by receivers.")
        )
    if spf.uses_ptr:
        found.append(
            Finding("SPF-PTR", Severity.LOW, "SPF uses the deprecated ptr mechanism",
                    "The ptr mechanism is slow, unreliable and deprecated (RFC 7208 4.6.4/5.5); "
                    "receivers may skip it, and it costs a scarce DNS lookup.",
                    remediation="Replace ptr with ip4/ip6 or a/mx mechanisms.")
        )
    if spf.broken_includes:
        found.append(
            Finding("SPF-INCLUDE-BROKEN", Severity.MEDIUM,
                    "SPF include/redirect target has no SPF record",
                    f"The include/redirect target(s) {', '.join(spf.broken_includes)} resolve but "
                    "publish no SPF record, so evaluating the record returns permerror (RFC 7208 "
                    "5.2/6.1) and receivers ignore SPF -- often a typo or a provider that dropped "
                    "its record.",
                    remediation="Fix or remove the include/redirect, or point it at a name that "
                    "publishes an SPF record.")
        )
    return found


def _invalid_rua_uris(uris: Tuple[str, ...]) -> List[str]:
    """Report URIs whose scheme is neither ``mailto:`` nor ``https:`` -- a destination that
    cannot receive reports, or (``http:``) receives them in the clear (RFC 7489 7.1, RFC 8460 3)."""
    return [uri for uri in uris if not uri.lower().startswith(("mailto:", "https:"))]


def _dmarc_findings(dmarc: DmarcPolicy) -> List[Finding]:
    """Findings from a *present* DMARC record: a weak policy, a partial rollout, unprotected
    subdomains, or no aggregate reporting -- the depth beyond "is there a DMARC record"."""
    findings: List[Finding] = []
    if dmarc.multiple_records:
        findings.append(
            Finding("DMARC-MULTIPLE", Severity.MEDIUM, "Multiple DMARC records",
                    "More than one DMARC record is a permerror; receivers then apply no DMARC "
                    "at all (RFC 7489 6.6.3), so the policy has no effect.")
        )
    if dmarc.policy not in ("none", "quarantine", "reject"):
        # p= is required and must be one of none/quarantine/reject; a record with no p= tag, or
        # one whose p= is an unknown value (a typo like p=rejcet), is invalid and receivers apply
        # no DMARC to it (RFC 7489 6.6.3), so the domain gets no protection despite publishing a
        # record. The remaining findings assume a real policy, so stop here rather than report it.
        detail = (
            "A DMARC record must carry a p= tag set to none, quarantine or reject; "
            f"'{dmarc.policy}' is not a valid policy, " if dmarc.policy
            else "A DMARC record must carry a p= tag; without it "
        )
        findings.append(
            Finding("DMARC-INVALID", Severity.MEDIUM, "DMARC record has no valid policy (p=)",
                    detail + "so the record is invalid and receivers discard it (RFC 7489 6.6.3): "
                    "the domain gets no DMARC protection even though it publishes a record.",
                    remediation="Set p=reject (or p=quarantine; p=none only monitors).")
        )
        return findings
    if dmarc.policy == "none":
        findings.append(
            Finding("DMARC-NONE", Severity.LOW, "DMARC policy is none",
                    "p=none only monitors; it does not stop spoofed mail.")
        )
    else:
        if dmarc.pct is not None and dmarc.pct < 100:
            findings.append(Finding("DMARC-PARTIAL", Severity.MEDIUM,
                f"DMARC applies to only {dmarc.pct}% of mail",
                f"pct={dmarc.pct} subjects only that share of failing mail to the policy, so a "
                f"spoofed message has roughly a {100 - dmarc.pct}% chance of slipping through.",
                remediation="Remove pct, or set pct=100."))
        if dmarc.subdomain_policy == "none":
            findings.append(Finding("DMARC-SUBDOMAIN-UNPROTECTED", Severity.MEDIUM,
                "DMARC leaves subdomains unprotected (sp=none)",
                f"The domain enforces p={dmarc.policy} but sp=none, so subdomains are not covered "
                "and an attacker can spoof mail from any name under the domain.",
                remediation="Set sp=quarantine or sp=reject."))
    if not dmarc.rua:
        findings.append(Finding("DMARC-NO-RUA", Severity.LOW,
            "DMARC has no aggregate-report address",
            "Without an rua address the domain receives no DMARC aggregate reports, so it has no "
            "visibility into who sends -- or spoofs -- as the domain, and cannot safely tighten "
            "the policy toward enforcement.",
            remediation="Add rua=mailto:<address> to the DMARC record."))
    else:
        invalid = _invalid_rua_uris(dmarc.rua)
        if invalid:
            findings.append(Finding("DMARC-RUA-INVALID", Severity.LOW,
                "DMARC report address has an invalid scheme",
                f"The rua destination(s) {', '.join(invalid)} are neither mailto: nor https:, so "
                "reports cannot be delivered (an http: URI would also be sent in the clear); the "
                "reporting the policy relies on silently fails.",
                remediation="Use a mailto: or https: URI for each rua destination."))
    return findings


def assess_policies(policies: DomainPolicies) -> List[Finding]:
    """Domain-level findings from the published mail policy (SPF, DMARC, DKIM, MTA-STS)."""
    findings = _spf_findings(policies)

    dmarc = policies.dmarc
    if dmarc is not None:
        if not dmarc.present:
            findings.append(
                Finding("DMARC-MISSING", Severity.MEDIUM, "No DMARC record",
                        "Without DMARC, SPF/DKIM failures are not acted on.",
                        remediation="Publish a _dmarc record with p=quarantine or p=reject.")
            )
        else:
            findings.extend(_dmarc_findings(dmarc))

    if not policies.dkim:
        findings.append(
            Finding("DKIM-NONE", Severity.LOW, "No DKIM key found",
                    "No DKIM key was found under the common selectors (discovery is best-effort).")
        )
    for key in policies.dkim:
        if key.error is not None:
            findings.append(
                Finding("DKIM-INVALID", Severity.MEDIUM, f"Malformed DKIM key ({key.selector})",
                        f"The DKIM key published at this selector is unusable ({key.error}), so a "
                        "signature made with it cannot verify and mail is effectively unsigned.",
                        remediation="Republish a valid DKIM key record for this selector.")
            )
            continue
        if key.revoked:
            findings.append(
                Finding("DKIM-REVOKED", Severity.MEDIUM, f"DKIM key revoked ({key.selector})",
                        "An empty p= revokes the key.")
            )
        elif key.key_type == "RSA" and (key.key_bits or 0) < 1024:
            findings.append(
                Finding("DKIM-WEAK", Severity.MEDIUM, f"Weak DKIM key ({key.selector})",
                        f"The RSA key is {key.key_bits} bits, below the RFC 8301 floor of 1024.")
            )
        if key.testing:
            findings.append(
                Finding("DKIM-TESTING", Severity.LOW, f"DKIM key in testing mode ({key.selector})",
                        "t=y tells receivers to treat a DKIM failure as if unsigned, so the "
                        "signature is not actually enforced.",
                        remediation="Remove t=y once the selector is in production.")
            )
        weak_hashes = [h for h in key.hash_algorithms if h in _WEAK_DKIM_HASHES]
        strong_hashes = [h for h in key.hash_algorithms if h in _STRONG_DKIM_HASHES]
        if not key.revoked and weak_hashes and not strong_hashes:
            findings.append(
                Finding("DKIM-WEAK-HASH", Severity.MEDIUM,
                        f"DKIM key restricted to a weak hash ({key.selector})",
                        f"The h= tag offers only {', '.join(weak_hashes)}; RFC 8301 forbids "
                        "rsa-sha1, so a signature under this key uses a hash a conforming receiver "
                        "must reject, leaving the mail effectively unsigned.",
                        remediation="Allow sha256 in the h= tag, or drop h= to accept all hashes.")
            )

    mtasts = policies.mtasts
    if mtasts is not None:
        if not mtasts.present:
            findings.append(
                Finding("MTASTS-MISSING", Severity.LOW, "No MTA-STS",
                        "The domain does not publish MTA-STS, so a sender cannot require TLS.")
            )
        elif mtasts.multiple_records:
            findings.append(
                Finding("MTASTS-MULTIPLE", Severity.MEDIUM, "Multiple MTA-STS records",
                        "More than one v=STSv1 TXT record makes senders assume no MTA-STS policy "
                        "at all (RFC 8461 3.1), so the policy has no effect.")
            )
        elif not mtasts.policy_fetched:
            reason = mtasts.error or "unknown"
            findings.append(
                Finding("MTASTS-UNREACHABLE", Severity.MEDIUM, "MTA-STS policy not retrievable",
                        f"The _mta-sts TXT exists but its HTTPS policy failed: {reason}.")
            )
        elif not mtasts.valid:
            findings.append(
                Finding("MTASTS-INVALID", Severity.MEDIUM, "MTA-STS policy is malformed",
                        "The HTTPS policy is missing a required field (version: STSv1, a valid "
                        "mode, a positive max_age, or an mx when the mode applies TLS), so a "
                        "conforming sender discards it (RFC 8461 3.2) and the domain gets no "
                        "MTA-STS protection despite publishing a policy.",
                        remediation="Publish a policy with version, mode, mx and max_age.")
            )
        elif mtasts.mode != "enforce":
            findings.append(
                Finding("MTASTS-NOT-ENFORCE", Severity.LOW, f"MTA-STS mode is {mtasts.mode or '?'}",
                        "Only mode: enforce actually requires authenticated TLS.")
            )
        elif mtasts.max_age is not None and mtasts.max_age < _MTASTS_MIN_MAX_AGE:
            findings.append(
                Finding("MTASTS-SHORT-MAXAGE", Severity.LOW,
                        f"MTA-STS max_age is short ({mtasts.max_age}s)",
                        "A short max_age means senders cache the policy only briefly, widening "
                        "the window in which an attacker can strip it (RFC 8461 recommends "
                        "at least two weeks).",
                        remediation="Set max_age to 1209600 (two weeks) or more.")
            )

    tlsrpt = policies.tlsrpt
    if tlsrpt is not None:
        if not tlsrpt.present:
            findings.append(
                Finding("TLSRPT-MISSING", Severity.INFO, "No TLS-RPT",
                        "Without TLS-RPT the domain gets no reports of TLS delivery failures.")
            )
        elif tlsrpt.multiple_records:
            findings.append(
                Finding("TLSRPT-MULTIPLE", Severity.LOW, "Multiple TLS-RPT records",
                        "More than one v=TLSRPTv1 record makes senders assume the domain has no "
                        "TLS-RPT at all (RFC 8460 3), so no TLS-failure reports are sent.",
                        remediation="Publish exactly one _smtp._tls TXT record.")
            )
        elif not tlsrpt.rua:
            findings.append(
                Finding("TLSRPT-NO-RUA", Severity.INFO, "TLS-RPT has no report address",
                        "The TLS-RPT record names no rua destination, so no TLS-failure reports "
                        "are sent anywhere and the record has no effect.")
            )
        else:
            invalid = _invalid_rua_uris(tlsrpt.rua)
            if invalid:
                findings.append(
                    Finding("TLSRPT-RUA-INVALID", Severity.LOW, "TLS-RPT report address is invalid",
                            f"The rua destination(s) {', '.join(invalid)} are neither mailto: nor "
                            "https:, so TLS-failure reports cannot be delivered -- and an http: "
                            "URI would carry them in the clear (RFC 8460 3 requires mailto/https).",
                            remediation="Use a mailto: or https: URI for each rua destination.")
                )

    bimi = policies.bimi
    if bimi is not None and bimi.present:
        dmarc = policies.dmarc
        if dmarc is None or dmarc.policy not in ("quarantine", "reject"):
            findings.append(
                Finding("BIMI-INEFFECTIVE", Severity.LOW, "BIMI without enforced DMARC",
                        "A BIMI record is published, but BIMI only takes effect on top of a "
                        "DMARC policy of quarantine or reject, so no logo will be shown.")
            )
        elif bimi.location and not bimi.authority:
            findings.append(
                Finding("BIMI-NO-VMC", Severity.INFO, "BIMI has no VMC",
                        "The BIMI record has a logo but no Verified Mark Certificate (a=), so "
                        "mailbox providers that require a VMC (such as Gmail) will not show it.")
            )
        insecure = [url for url in (bimi.location, bimi.authority)
                    if url and not url.lower().startswith("https://")]
        if insecure:
            findings.append(
                Finding("BIMI-INSECURE-URL", Severity.LOW, "BIMI URL is not HTTPS",
                        f"The BIMI record points to {', '.join(insecure)} over a non-HTTPS URL; "
                        "the BIMI specification requires the logo (l=) and VMC (a=) URLs to use "
                        "https, and a cleartext fetch lets an on-path attacker swap the logo or "
                        "the mark certificate.",
                        remediation="Use https URLs for the BIMI l= and a= tags.")
            )
    return findings
