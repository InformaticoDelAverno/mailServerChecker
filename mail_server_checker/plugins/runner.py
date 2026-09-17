"""Running loaded plugins and folding their results into the report.

Plugins run *after* the grade is computed, and each is handed a
:class:`ServerView` with no score in it, so a plugin -- absent, broken or
third-party -- cannot move the number an auditor relies on. A plugin that raises
becomes a finding that names it, never a dead scan.

The per-service checks run once for every reachable mail service; the fleet
checks run once, at the end, over all of them (see :func:`run_fleet`).
"""

from __future__ import annotations

from typing import Any, Dict, List, Sequence, cast

from ..models import EndpointResult, Finding, MailTargetResult, Severity, VulnerabilityMatch
from . import Detected, FleetView, ForTarget, Plugin, ServerView, Undetermined


def run_plugins(results: Sequence[MailTargetResult], plugins: Sequence[Plugin]) -> None:
    for result in results:
        for endpoint in result.endpoints:
            if not endpoint.reachable:
                continue
            view = ServerView.from_endpoint(endpoint, result)
            for plugin in plugins:
                if plugin.kind == "fleet":
                    continue  # a fleet check sees the whole scan; run_fleet handles it
                _run_one(plugin, view, endpoint)


def _run_one(plugin: Plugin, view: ServerView, endpoint: EndpointResult) -> None:
    try:
        outcome = cast(Any, plugin.check)(view)
        _record(plugin, outcome, endpoint)
    except Exception as exc:  # a broken plugin must not break the scan
        # This covers both check() and _record(): a plugin that returns, say, a Detected with an
        # unknown severity string would otherwise raise inside _record and abort the whole scan,
        # dropping every later plugin, endpoint and the fleet phase -- breaking the isolation the
        # module promises. Reported as a finding that names the plugin, and the scan continues.
        endpoint.findings.append(
            Finding(
                id=f"PLUGIN-ERROR-{plugin.id}",
                severity=Severity.INFO,
                title=f"Plugin {plugin.id} failed",
                description=str(exc),
            )
        )


def _record(plugin: Plugin, outcome: Any, endpoint: EndpointResult) -> None:
    if outcome is None or outcome is False:
        return

    if isinstance(outcome, Undetermined):
        needs = ", ".join(outcome.needs) or "more data"
        endpoint.findings.append(
            Finding(
                id=f"{plugin.id}-UNDETERMINED",
                severity=Severity.INFO,
                title=f"{plugin.name}: not determined",
                description=f"Needs {needs}.",
            )
        )
        return

    if isinstance(outcome, Detected):
        severity = Severity(outcome.severity) if outcome.severity else plugin.severity
        evidence = list(outcome.evidence)
        note = f" {outcome.note}" if outcome.note else ""
    else:  # any other truthy value (e.g. True): affected, no evidence
        severity = plugin.severity
        evidence = []
        note = ""

    description = plugin.description + note
    if plugin.kind == "vulnerability":
        endpoint.vulnerabilities.append(
            VulnerabilityMatch(
                id=plugin.id,
                name=plugin.name,
                severity=severity,
                description=description,
                remediation=plugin.remediation,
                references=list(plugin.references),
                evidence=evidence,
            )
        )
    else:
        endpoint.findings.append(
            Finding(
                id=plugin.id,
                severity=severity,
                title=plugin.name,
                description=description,
                remediation=plugin.remediation,
                items=evidence,
                references=list(plugin.references),
            )
        )


def run_fleet(plugins: Sequence[Plugin], fleet: FleetView) -> Dict[str, List[Finding]]:
    """Run the fleet checks, returning findings keyed by service address.

    Separate from :func:`run_plugins` because it happens at a different time:
    after every service, once, over all of them. A fleet check returns
    :class:`ForTarget` values saying which service each finding belongs to; one
    naming a service the scan never produced is dropped rather than invented, and
    a fleet check that raises becomes a finding on the first service, never a dead
    scan.
    """
    by_target: Dict[str, List[Finding]] = {}
    known = {server.target for server in fleet.servers}

    for plugin in plugins:
        if plugin.kind != "fleet":
            continue
        try:
            returned = cast(Any, plugin.check)(fleet)
        except Exception as exc:  # a broken plugin must not break the scan
            if fleet.servers:
                by_target.setdefault(fleet.servers[0].target, []).append(
                    Finding(
                        id=f"PLUGIN-ERROR-{plugin.id}",
                        severity=Severity.INFO,
                        title=f"Plugin {plugin.id} failed",
                        description=str(exc),
                    )
                )
            continue

        outcomes = returned if isinstance(returned, list) else [returned]
        for outcome in outcomes:
            if not isinstance(outcome, ForTarget):
                continue
            if outcome.target not in known:
                continue
            finding = outcome.finding
            if not isinstance(finding, Finding):
                finding = Finding(
                    id=plugin.id,
                    severity=plugin.severity,
                    title=plugin.name,
                    description=plugin.description,
                    remediation=plugin.remediation,
                    references=list(plugin.references),
                )
            by_target.setdefault(outcome.target, []).append(finding)
    return by_target
