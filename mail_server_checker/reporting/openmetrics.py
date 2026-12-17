"""OpenMetrics (Prometheus) exposition, so a scan can be scraped and alerted on.

A gauge per mail service (reachable, score, vulnerable) with domain/service labels,
a gauge per finding (domain-level and per-service, labelled with its id and severity),
plus the run totals. The point is a dashboard that goes red when a service's grade
drops, a vulnerability appears or a domain finding like DNSSEC-BROKEN is raised -- the
same numbers the other formats show, in the shape a time-series database wants. What the
run did not check is a family of its own, ``..._scan_not_checked{kind=...}``, read from the
same source as every other format (:func:`.common.unchecked`): 1 for a gap of the whole run
(``active-probes``, ``trust``), the number of places for the others (``incomplete``,
``dnssec``, ``tls-auth``) -- so a ``service_vulnerable 0`` next to
``scan_not_checked{kind="active-probes"} 1`` reads as "not assessed", not as clean. Ends
with the required ``# EOF``.
"""

from __future__ import annotations

from typing import List, Tuple

from ..i18n import DEFAULT_LANGUAGE, Translator
from ..messages import MESSAGES
from ..models import ComplianceStatus, EndpointResult, MailScanReport
from .common import unchecked

_PREFIX = "mail_server_checker"


def _escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _labels(**pairs: str) -> str:
    return ",".join(f'{name}="{_escape(value)}"' for name, value in pairs.items())


def _family(name: str, help_text: str, samples: List[str]) -> List[str]:
    return [f"# HELP {name} {help_text}", f"# TYPE {name} gauge", *samples]


def _vulnerable(endpoint: EndpointResult) -> bool:
    """Whether a vulnerability established against the service itself matched (not an
    undetermined, client-side or local-only one)."""
    return any(match.counts_against_the_server for match in endpoint.vulnerabilities)


def render(report: MailScanReport) -> str:
    services: List[Tuple[str, EndpointResult]] = [
        (result.target.host, endpoint)
        for result in report.results
        for endpoint in result.endpoints
    ]
    reachable_count = sum(1 for _, endpoint in services if endpoint.reachable)
    vulnerable_count = sum(1 for _, endpoint in services if _vulnerable(endpoint))
    compliance_failures = sum(
        outcome.status is ComplianceStatus.FAIL
        for _, endpoint in services for outcome in endpoint.compliance
    ) + sum(
        outcome.status is ComplianceStatus.FAIL
        for result in report.results for outcome in result.compliance
    )

    # every finding -- domain-level (SPF/DMARC/DNSSEC/MX...) with an empty service label, and
    # per-service -- so a dashboard can alert on a specific id or severity, not just on a score.
    findings: List[str] = []
    domain_compliance: List[str] = []
    for result in report.results:
        for outcome in result.compliance:
            marked = _labels(domain=result.target.host, profile=outcome.profile_id,
                             status=outcome.status.value)
            domain_compliance.append(f"{_PREFIX}_domain_compliance{{{marked}}} 1")
        for finding in result.findings:
            marked = _labels(domain=result.target.host, service="",
                             id=finding.id, severity=finding.severity.value)
            findings.append(f"{_PREFIX}_finding{{{marked}}} 1")
        for endpoint in result.endpoints:
            address = f"{endpoint.host}:{endpoint.port}"
            for finding in endpoint.findings:
                marked = _labels(domain=result.target.host, service=address,
                                 id=finding.id, severity=finding.severity.value)
                findings.append(f"{_PREFIX}_finding{{{marked}}} 1")

    lines: List[str] = []
    lines += _family(
        f"{_PREFIX}_scan_services", "Mail services scanned.",
        [f"{_PREFIX}_scan_services {len(services)}"],
    )
    lines += _family(
        f"{_PREFIX}_scan_reachable", "Services that responded.",
        [f"{_PREFIX}_scan_reachable {reachable_count}"],
    )
    lines += _family(
        f"{_PREFIX}_scan_vulnerable", "Services with a known vulnerability.",
        [f"{_PREFIX}_scan_vulnerable {vulnerable_count}"],
    )
    # An incomplete service (a probe that kept failing on the network) is counted apart: its
    # verdict is at best unknown and its score covers only what was measured.
    lines += _family(
        f"{_PREFIX}_scan_incomplete", "Services scanned only in part (SCAN-INCOMPLETE).",
        [f"{_PREFIX}_scan_incomplete "
         f"{sum(1 for _, endpoint in services if endpoint.incomplete)}"],
    )
    lines += _family(
        f"{_PREFIX}_scan_not_checked",
        "What the run did not check, by kind: 1 for the whole run (active-probes, trust), "
        "else the number of places (incomplete, dnssec, tls-auth, probes-not-tested, "
        "target-error).",
        [f"{_PREFIX}_scan_not_checked{{{_labels(kind=notice.kind)}}} "
         f"{len(notice.where) or 1}"
         for notice in unchecked(report, Translator(DEFAULT_LANGUAGE, MESSAGES))],
    )
    lines += _family(
        f"{_PREFIX}_scan_compliance_failures", "Service/profile pairs that failed a profile.",
        [f"{_PREFIX}_scan_compliance_failures {compliance_failures}"],
    )
    lines += _family(
        f"{_PREFIX}_scan_findings", "Findings raised (domain-level and per-service).",
        [f"{_PREFIX}_scan_findings {len(findings)}"],
    )
    scores = [endpoint.score.final_score for _, endpoint in services
              if endpoint.score is not None and endpoint.reachable and not endpoint.incomplete]
    if scores:
        # The figure the summary of every other format prints (scanner.summarise: the final,
        # capped scores of the reachable services, one decimal); absent -- never an invented
        # 0 -- when no reachable service has a score.
        lines += _family(
            f"{_PREFIX}_scan_average_score", "Mean score across scored services.",
            [f"{_PREFIX}_scan_average_score {round(sum(scores) / len(scores), 1)}"],
        )

    reachable: List[str] = []
    score: List[str] = []
    vulnerable: List[str] = []
    compliance: List[str] = []
    for domain, endpoint in services:
        address = f"{endpoint.host}:{endpoint.port}"
        labels = _labels(domain=domain, service=address)
        up = 1 if endpoint.reachable else 0
        reachable.append(f"{_PREFIX}_service_reachable{{{labels}}} {up}")
        if not endpoint.reachable:
            continue
        vulnerable.append(
            f"{_PREFIX}_service_vulnerable{{{labels}}} {1 if _vulnerable(endpoint) else 0}"
        )
        for outcome in endpoint.compliance:
            marked = _labels(domain=domain, service=address,
                             profile=outcome.profile_id, status=outcome.status.value)
            compliance.append(f"{_PREFIX}_service_compliance{{{marked}}} 1")
        if endpoint.score is not None:
            scored = _labels(
                domain=domain, service=address,
                grade=endpoint.grade or "", verdict=endpoint.verdict.value,
            )
            score.append(f"{_PREFIX}_service_score{{{scored}}} {endpoint.score.final_score}")

    lines += _family(f"{_PREFIX}_service_reachable", "1 if the service responded.", reachable)
    lines += _family(f"{_PREFIX}_service_score", "Service score, 0-100.", score)
    lines += _family(
        f"{_PREFIX}_service_vulnerable", "1 if a known vulnerability matched.", vulnerable
    )
    lines += _family(
        f"{_PREFIX}_service_compliance",
        "1 per service/profile, labelled with the pass/fail/not-assessed status.", compliance
    )
    lines += _family(
        f"{_PREFIX}_domain_compliance",
        "1 per domain/mail-conformance-profile, labelled with the pass/fail/not-assessed status.",
        domain_compliance,
    )
    lines += _family(
        f"{_PREFIX}_finding",
        "1 per finding, labelled with domain, service (empty if domain-level), id and severity.",
        findings,
    )
    lines.append("# EOF")
    return "\n".join(lines) + "\n"
