"""Comparing a scan against an earlier JSON report.

A report says how a mail service is today. What an operator usually needs to know
is what *changed* -- what appeared since the last audit, what was fixed, and what
got worse in silence after a package update or a DNS edit nobody announced. This
reads a JSON report as the baseline and reports the movement, keyed on identifiers
rather than on text so a finding that reappears is not mistaken for a new one.

Mail has two layers, so it compares two things: each **service** (a host on a
port -- its grade, findings, vulnerabilities, offered algorithms and certificate)
and each **domain**'s published policy (the SPF/DKIM/DMARC/MTA-STS/TLS-RPT
findings), which belong to the domain, not to any one exchanger.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

from .models import MailScanReport

_GRADE_ORDER = ["A+", "A", "B", "C", "D", "E", "F"]


class CompareError(Exception):
    """A baseline report could not be read."""


def _rank(grade: Any) -> int:
    """A grade's position, worst for anything ungraded (empty, unknown)."""
    return _GRADE_ORDER.index(grade) if grade in _GRADE_ORDER else len(_GRADE_ORDER)


@dataclass
class _Service:
    grade: Any = None
    findings: Set[str] = field(default_factory=set)
    vulnerabilities: Set[str] = field(default_factory=set)
    algorithms: Dict[str, Set[str]] = field(default_factory=dict)
    """Offered algorithms per class (cipher, protocol, group, signature ...)."""
    certificate: str = ""
    """The leaf certificate's SHA-256 fingerprint, or '' when there is none."""


@dataclass
class Comparison:
    """The differences between a scan and its baseline."""

    changes: List[str] = field(default_factory=list)
    regressed: bool = False


def load_baseline(path: Path) -> Dict[str, Any]:
    """Read a JSON report, accepting either the wrapped or the bare form."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        report = data.get("report", data)
    except (OSError, json.JSONDecodeError, AttributeError) as exc:
        raise CompareError(f"cannot read baseline {path}: {exc}") from exc
    if not isinstance(report, dict):
        raise CompareError(f"baseline {path} does not contain a report")
    return report


def _current(report: MailScanReport) -> Tuple[Dict[str, _Service], Dict[str, Set[str]]]:
    services: Dict[str, _Service] = {}
    domains: Dict[str, Set[str]] = {}
    for result in report.results:
        if result.target.discover_mx:
            domains[result.target.host] = {finding.id for finding in result.findings}
        for endpoint in result.endpoints:
            leaf = endpoint.certificate.leaf if endpoint.certificate is not None else None
            services[f"{endpoint.host}:{endpoint.port}"] = _Service(
                # Normalise an ungraded endpoint's "" to None to match the baseline side
                # (_baseline uses `... or None`); otherwise "" vs None reads as a phantom change.
                grade=endpoint.grade or None,
                findings={finding.id for finding in endpoint.findings},
                vulnerabilities={item.id for item in endpoint.vulnerabilities},
                algorithms={
                    cls.key: {alg.name for alg in cls.algorithms} for cls in endpoint.classes
                },
                certificate=leaf.fingerprint_sha256 if leaf is not None else "",
            )
    return services, domains


def _baseline(baseline: Dict[str, Any]) -> Tuple[Dict[str, _Service], Dict[str, Set[str]]]:
    services: Dict[str, _Service] = {}
    domains: Dict[str, Set[str]] = {}
    for result in baseline.get("results", []):
        target = result.get("target") or {}
        domain = target.get("host")
        if target.get("discover_mx") and isinstance(domain, str):
            domains[domain] = {f["id"] for f in result.get("findings") or []}
        for endpoint in result.get("endpoints") or []:
            certificates = (endpoint.get("certificate") or {}).get("certificates") or []
            services[f"{endpoint.get('host')}:{endpoint.get('port')}"] = _Service(
                grade=endpoint.get("grade") or None,
                findings={f["id"] for f in endpoint.get("findings") or []},
                vulnerabilities={item["id"] for item in endpoint.get("vulnerabilities") or []},
                algorithms={
                    cls.get("key", ""): {alg.get("name", "") for alg in cls.get("algorithms") or []}
                    for cls in endpoint.get("classes") or []
                },
                certificate=certificates[0].get("fingerprint_sha256", "") if certificates else "",
            )
    return services, domains


def _compare_service(key: str, here: _Service, there: _Service, out: Comparison) -> None:
    if here.grade != there.grade:
        regressed = _rank(here.grade) > _rank(there.grade)
        out.regressed = out.regressed or regressed
        direction = "regressed" if regressed else "improved"
        out.changes.append(f"{key}: {direction}, grade {there.grade or '-'} -> {here.grade or '-'}")

    for new in sorted(here.findings - there.findings):
        out.changes.append(f"{key}: NEW finding {new}")
        out.regressed = True
    for resolved in sorted(there.findings - here.findings):
        out.changes.append(f"{key}: resolved finding {resolved}")
    for new in sorted(here.vulnerabilities - there.vulnerabilities):
        out.changes.append(f"{key}: NEW vulnerability {new}")
        out.regressed = True
    for resolved in sorted(there.vulnerabilities - here.vulnerabilities):
        out.changes.append(f"{key}: resolved vulnerability {resolved}")

    for class_key in sorted(set(here.algorithms) | set(there.algorithms)):
        old = there.algorithms.get(class_key, set())
        new_offered = here.algorithms.get(class_key, set())
        for name in sorted(new_offered - old):
            out.changes.append(f"{key}: now offers {class_key} {name}")
        for name in sorted(old - new_offered):
            out.changes.append(f"{key}: no longer offers {class_key} {name}")

    # A leaf certificate that changed is worth a line -- on a service nobody reissued,
    # a new fingerprint is a reason to stop and find out why -- but not a regression itself.
    if here.certificate and there.certificate and here.certificate != there.certificate:
        out.changes.append(f"{key}: certificate changed {there.certificate} -> {here.certificate}")


def _report_new_service(key: str, here: _Service, out: Comparison) -> None:
    """List a newly-appearing service's findings and vulnerabilities (they are invisible
    otherwise), and treat a new service that is itself failing (grade F) as a regression: a
    config change that exposes a new insecure mail exchanger worsens the domain's posture and
    must gate ``--fail-on-regression`` -- topology growth that stays graded is not a regression."""
    for finding in sorted(here.findings):
        out.changes.append(f"{key}: NEW finding {finding}")
    for vuln in sorted(here.vulnerabilities):
        out.changes.append(f"{key}: NEW vulnerability {vuln}")
    if here.grade == "F":
        out.regressed = True


def compare(current: MailScanReport, baseline: Dict[str, Any]) -> Comparison:
    """Report every change from ``baseline`` to ``current``."""
    now_services, now_domains = _current(current)
    old_services, old_domains = _baseline(baseline)
    out = Comparison()

    for key in sorted(set(now_services) | set(old_services)):
        here = now_services.get(key)
        there = old_services.get(key)
        if there is None:
            assert here is not None  # key is in the union of both, so not both can be None
            out.changes.append(f"{key}: new service")
            _report_new_service(key, here, out)
        elif here is None:
            out.changes.append(f"{key}: gone from the scan")
        else:
            _compare_service(key, here, there, out)

    for domain in sorted(set(now_domains) | set(old_domains)):
        # Domain policy findings (SPF/DKIM/DMARC/MTA-STS/TLS-RPT) are domain-level, not carried by
        # any endpoint, so a domain scanned in only one run must still be diffed here: against an
        # empty set, so a newly-appearing domain's policy problems are reported and gate CI (and a
        # gone domain's are listed resolved), instead of falling through every change and gate.
        here_f = now_domains.get(domain, set())
        there_f = old_domains.get(domain, set())
        for new in sorted(here_f - there_f):
            out.changes.append(f"{domain} (policy): NEW finding {new}")
            out.regressed = True
        for resolved in sorted(there_f - here_f):
            out.changes.append(f"{domain} (policy): resolved finding {resolved}")

    return out
