"""CSV: one row per mail service, for a spreadsheet or a pipeline.

A flat view -- one line per (target, host, port) -- with EVERY measured fact in its
own column, nothing summarised away: the negotiation state and banner, the score and
its caps, the offered protocols/cipher suites/groups/signatures by name, the whole
grading breakdown (each algorithm with its category), the full certificate, the
handshake features, DANE, CAA, OCSP and Certificate Transparency, and the findings,
vulnerabilities and compliance results by identifier. The domain-level findings (SPF,
DMARC, DKIM, MTA-STS, DNSSEC, MX...) and the domain-level ``mail-conformance`` compliance
belong to the target rather than a service, so they ride along in ``domain_findings`` and
``domain_compliance`` columns repeated on each of its service rows; a target with no service
to probe (a null MX) still gets one row so they are never dropped. Columns
are in English, like the other machine formats. Lists share a cell (``;``-separated); the
per-class breakdown uses ``|`` within a class.
"""

from __future__ import annotations

import csv
import io
import time
from typing import Optional

from ..models import CertificateChain, EndpointResult, MailScanReport

_HEADER = [
    "target", "host", "port", "protocol", "implicit_tls", "reachable", "error",
    "starttls_advertised", "starttls_accepted", "banner", "capabilities", "auth_mechanisms",
    "grade", "verdict", "base_score", "final_score", "applied_caps",
    "strength_bits", "strength_level", "strength_limiting",
    "tls_versions", "post_quantum", "cipher_suites", "key_groups", "signature_algorithms",
    "classes",
    "cert_subject", "cert_issuer", "cert_key", "cert_curve", "cert_serial", "cert_sans",
    "cert_not_before", "cert_not_after", "cert_trust", "hostname_match", "cert_signature",
    "ocsp_staple", "sct_count", "verified_scts", "aia_completed", "sslv2_export_ciphers",
    "dane", "dane_dnssec", "dane_downgrade", "caa", "features",
    "findings", "vulnerabilities", "compliance", "domain_findings", "domain_compliance",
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
_FORMULA_LEAD = ("=", "+", "-", "@", "\t", "\r")


def _safe_row(cells: list) -> list:
    """Neutralise spreadsheet formula injection: a cell of server-controlled text (a banner, a
    certificate subject/SAN, a CAA value...) that begins with a formula character is prefixed with
    an apostrophe, so opening the report cannot execute a formula the scanned server chose."""
    return [
        "'" + cell if isinstance(cell, str) and cell.startswith(_FORMULA_LEAD) else cell
        for cell in cells
    ]


def render(report: MailScanReport) -> str:
    """The report as CSV text."""
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(_HEADER)
    for result in report.results:
        # domain-level findings (SPF/DMARC/DKIM/MTA-STS/DNSSEC/MX...) belong to the target, not
        # a service, so they are repeated on each of its service rows (a flat table denormalises).
        domain_findings = ";".join(f.id for f in result.findings)
        domain_compliance = ";".join(
            f"{c.profile_id}:{c.status.value}" for c in result.compliance)
        if not result.endpoints:
            # a target with no service to probe (e.g. a null MX) still carries its domain columns
            writer.writerow(_safe_row([result.target.raw] + [""] * (len(_HEADER) - 3)
                            + [domain_findings, domain_compliance]))
            continue
        for endpoint in result.endpoints:
            chain = endpoint.certificate
            leaf = chain.leaf if chain is not None else None
            strength = endpoint.strength
            score = endpoint.score
            caa_records = endpoint.caa.records if endpoint.caa is not None else []
            writer.writerow(_safe_row([
                result.target.raw, endpoint.host, endpoint.port, endpoint.protocol,
                _yn(endpoint.implicit_tls), _yn(endpoint.reachable), endpoint.error or "",
                _yn(endpoint.starttls_advertised), _yn(endpoint.starttls_accepted),
                endpoint.banner, ";".join(endpoint.capabilities),
                ";".join(endpoint.auth_mechanisms),
                endpoint.grade, endpoint.verdict.value,
                score.base_score if score is not None else "",
                score.final_score if score is not None else "",
                ";".join(score.applied_caps) if score is not None else "",
                strength.effective_bits if strength is not None else "",
                strength.level_label if strength is not None else "",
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
                ";".join(f.id for f in endpoint.findings),
                ";".join(v.id for v in endpoint.vulnerabilities),
                ";".join(f"{c.profile_id}:{c.status.value}" for c in endpoint.compliance),
                domain_findings, domain_compliance,
            ]))
    return buffer.getvalue()
