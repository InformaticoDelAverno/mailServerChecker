"""SARIF 2.1.0: findings and vulnerabilities in the standard security interchange.

SARIF is what static-analysis and code-scanning tools (GitHub, others) read, so a
mail-security scan can feed a security dashboard. Every finding -- on a service or
on the domain -- and every known vulnerability becomes one result, with the
severity mapped to a SARIF level and the endpoint (or domain) as its location. Each
distinct finding id is also a *rule* with its title, description, help (the
remediation), default level, security severity and a help link, so a dashboard shows
what the result means and what to do without the human report at hand.

Each standard evaluated on a target is a result too, under the rule ``profile/<id>``: a
``warning`` when it fails, a ``note`` when it could not be assessed (or passes with
caveats), and none for a plain pass; the rule is a ``warning`` only when one of its results
is. Its message is ``<Name>: <status> — <detail>``, the
status in the report's language and the detail whole: every violation as ``item
(reason)``, then every requirement that could not be checked, marked "not verified: ...".

What the run did **not** check is said too, as every other format says it
(:func:`.common.unchecked`, the one source): each gap -- active probes not run, certificate
trust not evaluated, a service scanned only in part, DNSSEC that could not be validated, SASL
mechanisms inside TLS not read -- is a ``toolExecutionNotifications`` entry of the invocation
(level ``warning``, the sentence, the ``descriptor.id`` naming the kind and the places it
applies to), and ``run.properties`` carries ``activeProbes`` (``run``/``not-run``/``unknown``),
``certificateTrust`` (``evaluated``/``not-evaluated``/``unknown``), ``incompleteServices`` and
``notChecked`` (the kinds). An empty result list with those set is "not assessed", not clean.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional, Sequence

from .. import PRODUCT_NAME, __version__
from ..i18n import DEFAULT_LANGUAGE, Translator
from ..messages import MESSAGES
from ..models import ComplianceStatus, Finding, MailScanReport, Severity, VulnerabilityMatch
from .common import (
    active_probes_state,
    compliance_detail,
    not_scanned_places,
    trust_state,
    unchecked,
)

_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}

#: GitHub's ``security-severity`` scale (0-10), per severity.
_SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
    Severity.INFO: "0.5",
}

def _location(location: str) -> Dict[str, Any]:
    # The subject is a network resource (a host:port or a domain), not a source file, so it goes
    # in a logicalLocation -- the standard locations[] array a SARIF consumer (GitHub code
    # scanning) reads, so the finding shows against its host instead of with no location.
    return {"logicalLocations": [{"fullyQualifiedName": location, "kind": "resource"}]}


def _result(rule_id: str, level: str, message: str, location: str) -> Dict[str, Any]:
    return {
        "ruleId": rule_id,
        "level": level,
        "message": {"text": message},
        "locations": [_location(location)],
        "properties": {"location": location},
    }


def _message(title: str, items: Sequence[str]) -> str:
    """The result text: the title, then every one of its items -- a result is one target's,
    so its items are that target's detail and are never cut -- no separator when none."""
    listed = ", ".join(items)
    return f"{title}: {listed}" if listed else title


def _rule(
    rule_id: str, title: str, description: str, remediation: str, severity: Severity,
    references: Sequence[str], t: Translator,
) -> Dict[str, Any]:
    """The rule a result points at: what the finding is, why, and what to do -- every word
    of it in the report's language."""
    none = t("rep.sarif.no_remediation")
    rule: Dict[str, Any] = {
        "id": rule_id,
        "name": rule_id.replace("-", " ").replace("_", " ").title().replace(" ", ""),
        "shortDescription": {"text": title},
        "fullDescription": {"text": description or title},
        "help": {
            "text": remediation or none,
            "markdown": t("rep.sarif.fix", remediation=remediation) if remediation else none,
        },
        "defaultConfiguration": {"level": _LEVEL[severity]},
        "properties": {
            "security-severity": _SECURITY_SEVERITY[severity],
            "tags": ["security", "mail"],
        },
    }
    link = next((ref for ref in references if ref.startswith("http")), None)
    if link is not None:
        rule["helpUri"] = link
    return rule


def _finding_rule(finding: Finding, t: Translator) -> Dict[str, Any]:
    return _rule(finding.id, finding.title, finding.description, finding.remediation,
                 finding.severity, finding.references, t)


def _vulnerability_rule(match: VulnerabilityMatch, t: Translator) -> Dict[str, Any]:
    return _rule(match.id, f"{match.id}: {match.name}", match.description, match.remediation,
                 match.severity, match.references, t)


#: The ``security-severity`` of the rule of a standard some target fails: medium.
_PROFILE_SEVERITY = "5.5"


def _compliance_rule(profile_id: str, name: str, url: str, t: Translator) -> Dict[str, Any]:
    rule: Dict[str, Any] = {
        "id": f"profile/{profile_id}",
        "name": "Compliance" + profile_id.replace("-", " ").title().replace(" ", ""),
        "shortDescription": {"text": name or profile_id},
        "fullDescription": {"text": t("rep.sarif.conformance", name=name or profile_id)},
        "defaultConfiguration": {"level": "note"},
        "properties": {"tags": ["security", "mail", "compliance"]},
    }
    if url:
        rule["helpUri"] = url
    return rule


def render(report: MailScanReport, t: Optional[Translator] = None) -> str:
    """The report as a SARIF 2.1.0 document; ``t`` words the conformance outcomes (English
    when not given), like the rest of the messages, which come translated."""
    tr = t if t is not None else Translator(DEFAULT_LANGUAGE, MESSAGES)
    results: List[Dict[str, Any]] = []
    rules: Dict[str, Dict[str, Any]] = {}  # one rule per id, built on first sight

    def compliance(outcome: Any, location: str) -> None:
        """One standard on one target, as the common rule has it: ``profile/<id>``, a
        ``warning`` when it fails, a ``note`` when it could not be assessed or passes with
        caveats, and no result at all for a plain pass -- nothing to fix or review. The
        message is ``<Name>: <status> — <detail>``, with the whole detail (the violations as
        ``item (reason)``, then the requirements that could not be checked)."""
        detail = "; ".join(compliance_detail(outcome, tr))
        if outcome.status is ComplianceStatus.PASS and not detail:
            return
        rule_id = f"profile/{outcome.profile_id}"
        rule = rules.setdefault(rule_id, _compliance_rule(outcome.profile_id, outcome.name,
                                                          outcome.url, tr))
        level = "warning" if outcome.status is ComplianceStatus.FAIL else "note"
        # The rule is a warning only when one of its results is, and then it carries the
        # common security-severity of a failed standard ("5.5", medium); a standard that is
        # only ever not assessed is a note, with none.
        rule["defaultConfiguration"]["level"] = max(
            rule["defaultConfiguration"]["level"], level, key=("note", "warning").index)
        rule["properties"].update(
            {"security-severity": _PROFILE_SEVERITY}
            if rule["defaultConfiguration"]["level"] == "warning" else {})
        status = tr(f"rep.html.badge_{outcome.status.value.replace('-', '_')}")
        message = f"{outcome.name}: {status}"
        results.append(_result(rule_id, level, f"{message} — {detail}" if detail else message,
                               location))

    for target_result in report.results:
        target = target_result.target.raw
        for finding in target_result.findings:
            rules.setdefault(finding.id, _finding_rule(finding, tr))
            results.append(_result(finding.id, _LEVEL[finding.severity],
                                   _message(finding.title, finding.items), target))
        for outcome in target_result.compliance:
            compliance(outcome, target)
        for endpoint in target_result.endpoints:
            location = f"{endpoint.host}:{endpoint.port}"
            for finding in endpoint.findings:
                rules.setdefault(finding.id, _finding_rule(finding, tr))
                results.append(_result(finding.id, _LEVEL[finding.severity],
                                       _message(finding.title, finding.items), location))
            for vuln in endpoint.vulnerabilities:
                rules.setdefault(vuln.id, _vulnerability_rule(vuln, tr))
                results.append(_result(vuln.id, _LEVEL[vuln.severity],
                                       _message(f"{vuln.id}: {vuln.name}", vuln.evidence),
                                       location))
            for outcome in endpoint.compliance:
                compliance(outcome, location)

    gaps = unchecked(report, tr)
    notifications = [
        {
            "level": "warning",
            "message": {"text": notice.text},
            "descriptor": {"id": notice.kind},
            **({"locations": [_location(place) for place in notice.where]}
               if notice.where else {}),
        }
        for notice in gaps if notice.kind != "target-not-scanned"
    ] + [
        # Everything that could not be scanned -- a target of which nothing was scanned, or a
        # service that did not answer: one notification each, as an error, with its error in
        # the report's language, under one id whatever the cause (rules 33 and 41).
        {
            "level": "error",
            "message": {"text": f"{place}: {error}"},
            "descriptor": {"id": "target-not-scanned"},
            "locations": [_location(place)],
        }
        for place, error in not_scanned_places(report, tr)
    ]
    document = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": PRODUCT_NAME,
                        "version": __version__,
                        "rules": list(rules.values()),
                    }
                },
                "invocations": [{
                    # An incomplete service, or a target that could not be scanned whole, is an
                    # analysis that did not finish: said here, and by name in the
                    # notifications, as every other format says it.
                    "executionSuccessful": not any(
                        n.kind in ("incomplete", "target-error", "target-not-scanned")
                        for n in gaps) and all(
                        endpoint.reachable for result in report.results
                        for endpoint in result.endpoints),
                    "toolExecutionNotifications": notifications,
                }],
                "properties": {
                    "activeProbes": active_probes_state(report) or "unknown",
                    "certificateTrust": trust_state(report) or "unknown",
                    "incompleteServices": sum(
                        1 for result in report.results for endpoint in result.endpoints
                        if endpoint.incomplete),
                    "targetErrors": sum(1 for result in report.results if result.error),
                    "notChecked": [notice.kind for notice in gaps],
                },
                "results": results,
            }
        ],
    }
    return json.dumps(document, indent=2, ensure_ascii=False)
