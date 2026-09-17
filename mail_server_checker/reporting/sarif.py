"""SARIF 2.1.0: findings and vulnerabilities in the standard security interchange.

SARIF is what static-analysis and code-scanning tools (GitHub, others) read, so a
mail-security scan can feed a security dashboard. Every finding -- on a service or
on the domain -- and every known vulnerability becomes one result, with the
severity mapped to a SARIF level and the endpoint (or domain) as its location.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List

from .. import PRODUCT_NAME, __version__
from ..models import ComplianceStatus, MailScanReport, Severity

_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def _result(rule_id: str, level: str, message: str, location: str) -> Dict[str, Any]:
    # The subject is a network resource (a host:port or a domain), not a source file, so it goes
    # in a logicalLocation -- the standard results[].locations[] array a SARIF consumer (GitHub
    # code scanning) reads, so the finding shows against its host instead of with no location.
    return {
        "ruleId": rule_id,
        "level": level,
        "message": {"text": message},
        "locations": [
            {"logicalLocations": [{"fullyQualifiedName": location, "kind": "resource"}]}
        ],
        "properties": {"location": location},
    }


def render(report: MailScanReport) -> str:
    """The report as a SARIF 2.1.0 document."""
    results: List[Dict[str, Any]] = []
    for target_result in report.results:
        target = target_result.target.raw
        for finding in target_result.findings:
            results.append(
                _result(finding.id, _LEVEL[finding.severity], finding.description, target)
            )
        for outcome in target_result.compliance:
            level = "warning" if outcome.status is ComplianceStatus.FAIL else "note"
            detail = "; ".join(f"{v.subject} ({v.reason})" for v in outcome.violations)
            message = f"{outcome.name}: {outcome.status.value}"
            results.append(_result(
                f"COMPLIANCE-{outcome.profile_id}", level,
                f"{message} -- {detail}" if detail else message, target))
        for endpoint in target_result.endpoints:
            location = f"{endpoint.host}:{endpoint.port}"
            for finding in endpoint.findings:
                results.append(
                    _result(finding.id, _LEVEL[finding.severity], finding.description, location)
                )
            for vuln in endpoint.vulnerabilities:
                results.append(_result(vuln.id, _LEVEL[vuln.severity], vuln.name, location))
            for outcome in endpoint.compliance:
                level = "warning" if outcome.status is ComplianceStatus.FAIL else "note"
                detail = "; ".join(f"{v.subject} ({v.reason})" for v in outcome.violations)
                message = f"{outcome.name}: {outcome.status.value}"
                results.append(_result(
                    f"COMPLIANCE-{outcome.profile_id}", level,
                    f"{message} -- {detail}" if detail else message, location))

    document = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": PRODUCT_NAME,
                        "version": __version__,
                        "informationUri": "https://example.com/mailServerChecker",
                        "rules": [],
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(document, indent=2, ensure_ascii=False)
