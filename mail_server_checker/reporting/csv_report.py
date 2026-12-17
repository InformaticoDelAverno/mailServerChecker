"""CSV: one table, one row per entry -- a finding, a vulnerability, an evaluated standard, a
place scanned clean or one that could not be scanned -- under the service (or domain) it
belongs to.

The first columns are the family's common ones, in this order:
``target,kind,id,title,severity,status,detail,remediation``.

- ``kind``: ``finding``, ``vulnerability``, ``profile`` (one per standard evaluated on the
  place), ``ok`` (a place scanned with no finding and no vulnerability; its ``profile``
  rows come besides) and ``error`` (a place that could not be scanned: an unreachable
  service, or a target not scanned whole; ``detail`` is the error).
- ``id``: the finding's or vulnerability's id, or the standard's as it is
  (``mozilla-intermediate``).
- ``severity``: empty on ``profile``, ``ok`` and ``error`` rows. ``status``: ``pass``,
  ``fail`` or ``not-assessed`` on ``profile`` rows, empty on the rest. ``remediation``:
  empty on ``profile`` rows.
- ``detail``: the whole detail, never cut, joined with ``"; "``: a finding's items, a
  vulnerability's evidence, and for a standard every violation as ``item (reason)`` and
  then every requirement that could not be checked, marked "not verified: <text>" in the
  report's language.

Then this tool's own columns, with EVERY measured fact of the service, nothing summarised
away: the negotiation state and banner, the SASL mechanisms in cleartext and inside TLS
(and, when the latter could not be read, why: ``tls_auth_unread``), the score and its caps,
the offered protocols/cipher suites/groups/signatures by name, the whole grading breakdown
(each algorithm with its category), the full certificate, the handshake features, DANE,
CAA, OCSP and Certificate Transparency, and the vulnerabilities and compliance results by
identifier. ``active_probes`` (``run``/``not-run``, empty when the report does not say) is
on every service row, so an empty ``vulnerabilities`` cell next to ``not-run`` reads as "not
assessed", not as "no vulnerability"; ``cert_trust`` is ``not-checked`` when the chain was
not validated (``--no-trust``). The domain-level findings and standards (SPF, DMARC, DKIM,
MTA-STS, DNSSEC, MX, ``mail-conformance``...) belong to the target rather than a service,
so they are rows of their own with the service cells empty; ``domain_compliance`` and
``target_error`` are on every row of the target. Columns are in English, like the other
machine formats. Lists share a cell (``;``-separated); the per-class breakdown uses ``|``
within a class.
"""

from __future__ import annotations

import csv
import io
import time
from typing import List, Optional, Sequence

from .. import sanitize
from ..i18n import DEFAULT_LANGUAGE, Translator
from ..messages import MESSAGES
from ..models import (
    CertificateChain,
    ComplianceResult,
    EndpointResult,
    Finding,
    MailScanReport,
    VulnerabilityMatch,
)
from .common import (
    active_probes_state,
    compliance_detail,
    service_error_text,
    target_error_text,
    unjudged_profiles,
    upper_first,
)

#: The common columns first, in this order, the same in every checker of the family; then
#: this tool's own.
_COMMON = ["target", "kind", "id", "title", "severity", "status", "detail", "remediation"]

_HEADER = [
    *_COMMON, "host", "port", "protocol", "implicit_tls", "reachable", "error",
    "starttls_advertised", "starttls_accepted", "banner", "capabilities", "auth_mechanisms",
    "tls_auth_mechanisms", "tls_auth_unread",
    "grade", "verdict", "incomplete", "unmeasured", "active_probes", "probes_not_tested",
    "base_score",
    "final_score", "applied_caps",
    "strength_bits", "strength_level", "strength_limiting",
    "tls_versions", "post_quantum", "cipher_suites", "key_groups", "signature_algorithms",
    "classes",
    "cert_subject", "cert_issuer", "cert_key", "cert_curve", "cert_serial", "cert_sans",
    "cert_not_before", "cert_not_after", "cert_trust", "hostname_match", "cert_signature",
    "ocsp_staple", "sct_count", "verified_scts", "aia_completed", "sslv2_export_ciphers",
    "dane", "dane_dnssec", "dane_downgrade", "caa", "features",
    "vulnerabilities", "compliance", "domain_compliance", "target_error",
]


def _yn(value: Optional[bool]) -> str:
    return {True: "yes", False: "no", None: ""}[value]


def _date(epoch: Optional[int]) -> str:
    return time.strftime("%Y-%m-%d", time.gmtime(epoch)) if epoch is not None else ""


def _hostname_match(chain: Optional[CertificateChain]) -> str:
    if chain is None or chain.hostname_matches is None:
        return ""
    return "yes" if chain.hostname_matches else "no"


def _dane(endpoint: EndpointResult) -> str:
    if endpoint.dane is None or not endpoint.dane.records:
        return ""
    if endpoint.dane.matches is None:
        return "unknown"  # records present but none evaluable -- not a definite no-match
    return "match" if endpoint.dane.matches else "no-match"


def _dane_dnssec(endpoint: EndpointResult) -> str:
    if endpoint.dane is None or not endpoint.dane.records:
        return ""
    return {True: "ok", False: "unsigned", None: "unknown"}[endpoint.dane.dnssec_validated]


def _classes(endpoint: EndpointResult) -> str:
    """Every graded algorithm with its category, grouped by class (protocol/cipher/...)."""
    return ";".join(
        f"{c.key}:" + "|".join(f"{a.name}={a.category.value}" for a in c.algorithms)
        for c in endpoint.classes
    )


def _features(endpoint: EndpointResult) -> str:
    from .text import _features_line
    return _features_line(endpoint.features) if endpoint.features is not None else ""


#: Leading characters a spreadsheet treats as the start of a formula (RFC 4180 quoting parses
#: such a cell as text, but Excel/LibreOffice/Sheets strip the quotes and evaluate it).
def _safe_row(cells: list) -> list:
    """Every text cell through :func:`..sanitize.spreadsheet_cell`: a cell of server-controlled
    text (a banner, a certificate subject/SAN, a CAA value...) that begins with a formula
    character gets an apostrophe, so opening the report cannot execute a formula the scanned
    server chose, and its control and bidi characters are escaped (a ``cat`` of the file cannot
    be steered by them). Line breaks stay: a quoted CSV cell may hold them."""
    return [sanitize.spreadsheet_cell(cell) if isinstance(cell, str) else cell for cell in cells]


def _entries(findings: Sequence[Finding], vulnerabilities: Sequence[VulnerabilityMatch],
             compliance: Sequence[ComplianceResult], t: Translator, *, error: str,
             ok: bool) -> List[list]:
    """The entry cells (``kind`` to ``remediation``) of one place: an ``error`` row when it
    could not be scanned (its error in ``detail``), an ``ok`` row when it was scanned and has
    no finding or vulnerability, then every finding, vulnerability and evaluated standard,
    each with its whole detail (never cut)."""
    return (
        ([["error", "", "", "", "", error, ""]] if error else [])
        + ([["ok", "", "", "", "", "", ""]] if ok and not findings and not vulnerabilities
           else [])
        + [["finding", f.id, f.title, f.severity.value, "", "; ".join(f.items), f.remediation]
           for f in findings]
        + [["vulnerability", v.id, v.name, v.severity.value, "", "; ".join(v.evidence),
            v.remediation] for v in vulnerabilities]
        + [["profile", c.profile_id, c.name, "", c.status.value,
            "; ".join(compliance_detail(c, t)), ""] for c in compliance]
    )


def _endpoint_base(endpoint: EndpointResult, domain_compliance: str,
                   active_probes: str, t: Translator) -> list:
    chain = endpoint.certificate
    leaf = chain.leaf if chain is not None else None
    strength = endpoint.strength
    score = endpoint.score
    caa_records = endpoint.caa.records if endpoint.caa is not None else []
    return [
        endpoint.host, endpoint.port, endpoint.protocol,
        _yn(endpoint.implicit_tls), _yn(endpoint.reachable),
        upper_first(service_error_text(endpoint, t)) if endpoint.error else "",
        _yn(endpoint.starttls_advertised), _yn(endpoint.starttls_accepted),
        endpoint.banner, ";".join(endpoint.capabilities),
        ";".join(endpoint.auth_mechanisms),
        ";".join(endpoint.tls_auth_mechanisms), endpoint.tls_auth_unread or "",
        endpoint.grade, endpoint.verdict.value,
        _yn(endpoint.incomplete), ";".join(endpoint.unmeasured), active_probes,
        ";".join(f"{probe}:{reason}" for probe, reason in endpoint.probes_not_tested.items()),
        score.base_score if score is not None else "",
        score.final_score if score is not None else "",
        ";".join(score.applied_caps) if score is not None else "",
        strength.effective_bits if strength is not None else "",
        strength.level_id if strength is not None else "",  # a value: the JSON's level_id
        ";".join(strength.limiting) if strength is not None else "",
        ";".join(p.id for p in endpoint.protocols if p.supported),
        endpoint.post_quantum.value,
        ";".join(suite.name for suite in endpoint.cipher_suites),
        ";".join(group.name for group in endpoint.groups),
        ";".join(endpoint.signature_algorithms),
        _classes(endpoint),
        leaf.subject if leaf is not None else "",
        leaf.issuer if leaf is not None else "",
        f"{leaf.key_type} {leaf.key_bits or ''}".strip() if leaf is not None else "",
        leaf.curve if leaf is not None else "",
        leaf.serial if leaf is not None else "",
        ";".join(leaf.sans) if leaf is not None else "",
        _date(leaf.not_before) if leaf is not None else "",
        _date(leaf.not_after) if leaf is not None else "",
        chain.trust.value if chain is not None else "",
        _hostname_match(chain),
        leaf.signature_algorithm if leaf is not None else "",
        chain.stapled_ocsp if chain is not None else "",
        leaf.sct_count if leaf is not None else "",
        leaf.verified_scts if leaf is not None else "",
        "yes" if chain is not None and chain.aia_completed else "no",
        _yn(endpoint.sslv2_export_ciphers),
        _dane(endpoint), _dane_dnssec(endpoint),
        _yn(endpoint.dane_downgrade),
        ";".join(f"{r.tag}={r.value}" for r in caa_records),
        _features(endpoint),
        ";".join(v.id for v in endpoint.vulnerabilities),
        ";".join(f"{c.profile_id}:{c.status.value}" for c in endpoint.compliance),
        domain_compliance,
    ]


def render(report: MailScanReport, t: Optional[Translator] = None) -> str:
    """The report as CSV text; ``t`` words the marks inside ``detail`` ("not verified: ...",
    English when not given). Columns and values stay English, like every machine format."""
    tr = t if t is not None else Translator(DEFAULT_LANGUAGE, MESSAGES)
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(_HEADER)
    for result in report.results:
        domain_compliance = ";".join(
            f"{c.profile_id}:{c.status.value}" for c in result.compliance)
        # domain-level findings (SPF/DMARC/DKIM/MTA-STS/DNSSEC/MX...) belong to the target, not
        # a service: rows keyed by the target alone, with the service cells empty. A target with
        # no service to probe (e.g. a null MX) and no finding still gets one such row.
        # The target's own error (its MX lookup, an MX or SRV name, the domain checks not
        # finished) is on every row of the target, so a filter on it sees the gap (R3-04).
        target = result.target.raw
        target_error = upper_first(target_error_text(result.error, tr)) if result.error else ""
        domain_own = [""] * (len(_HEADER) - len(_COMMON) - 2) + [domain_compliance, target_error]
        # The domain's own rows: an error when it could not be scanned whole, ``ok`` for a
        # domain scanned with no service to probe (a null MX) and nothing found.
        rows = [[target, *cells, *domain_own] for cells in _entries(
            result.findings, (), result.compliance, tr, error=target_error,
            ok=not result.endpoints and not target_error)]
        for endpoint in result.endpoints:
            own = [*_endpoint_base(endpoint, domain_compliance, active_probes_state(report), tr),
                   target_error]
            # a service that did not answer is an ``error`` row (and is judged against no
            # standard); one that did and has no finding or vulnerability, ``ok``
            unreachable = ("" if endpoint.reachable
                           else upper_first(service_error_text(endpoint, tr)))
            rows += [[target, *cells, *own] for cells in _entries(
                endpoint.findings, endpoint.vulnerabilities, endpoint.compliance, tr,
                error=unreachable, ok=endpoint.reachable)]
        # Per target, its error/ok/finding/vulnerability rows (the domain's and every
        # service's) first, then all its profile rows: a stable sort keeps each group's order.
        for row in sorted(rows, key=lambda row: row[1] == "profile"):
            writer.writerow(_safe_row(row))
    # A standard asked for that no target could be judged on: one profile row each, with no
    # target, not assessed and why (rule 37).
    blank = [""] * (len(_HEADER) - len(_COMMON))
    nothing = tr("rep.detail.unverified", text=tr("cmp.unv.nothing_scanned"))
    writer.writerows([_safe_row(["", "profile", pid, name, "", "not-assessed", nothing, "",
                                 *blank]) for pid, name in unjudged_profiles(report)])
    return buffer.getvalue()
