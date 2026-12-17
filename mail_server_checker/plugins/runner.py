"""Running loaded plugins and folding their results into the report.

Plugins run *after* the grade is computed, and each is handed a
:class:`ServerView` with no score in it, so a plugin -- absent, broken or
third-party -- cannot move the number an auditor relies on. A plugin that raises
becomes a finding that names it, never a dead scan.

The per-service checks run once for every reachable mail service; the fleet
checks run once, at the end, over all of them (see :func:`run_fleet`).

A plugin's words (its name, description and remediation) are the literal strings of
its module, so a third-party plugin keeps working untouched; the builtin plugins are
translated by an overlay: when the message catalogue carries ``plg.<id>.name``,
``.description`` or ``.remediation`` for a plugin id, the reader's language wins over
the literal (:func:`plugin_text`), and the English phrases the builtin plugins put in their
evidence are turned into keys the same way (:func:`translate_evidence`, which
:mod:`reanalysis` reuses on the findings it carries over from a stored report).
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Pattern, Sequence, Set, Tuple, cast

from ..i18n import DEFAULT_LANGUAGE, Translator
from ..messages import MESSAGES
from ..models import EndpointResult, Finding, MailTargetResult, Severity, VulnerabilityMatch
from ..remediation import finding_text
from . import Detected, FleetView, ForTarget, Plugin, ServerView, Undetermined, texts

#: The English evidence phrases of the builtin plugins, and the key that says each one in the
#: reader's language (the named groups become the key's placeholders). Only applied to a
#: plugin the catalogue knows (one with a ``plg.<id>.name``), never to a third-party one.
_EVIDENCE_KEYS: Tuple[Tuple[Pattern[str], str], ...] = (
    (re.compile(r"^no MTA-STS enforce$"), "plg.STARTTLS-STRIPPABLE.ev_no_mtasts"),
    (re.compile(r"^no DANE/TLSA$"), "plg.STARTTLS-STRIPPABLE.ev_no_dane"),
    (re.compile(r"^(?P<client>.+): no shared protocol version$"),
     "plg.CLIENT-SIMULATION.ev_no_protocol"),
    (re.compile(r"^(?P<client>.+): no shared cipher \(needs another key type/suite\)$"),
     "plg.CLIENT-SIMULATION.ev_no_cipher"),
    (re.compile(r"^valid for (?P<days>\d+) days$"), "plg.CERT-EXCESSIVE-LIFETIME.ev_valid_for"),
    (re.compile(r"^issuer (?P<issuer>.+)$"), "plg.CAA-ISSUER-NOT-AUTHORISED.ev_issuer"),
    (re.compile(r"^CAA authorises: (?P<allowed>.+)$"),
     "plg.CAA-ISSUER-NOT-AUTHORISED.ev_authorises"),
    (re.compile(r"^also presented by: (?P<peers>.+)$"),
     "plg.shared-certificate.ev_also_presented_by"),
)


#: The simulated clients' English names, and the key that says each in the reader's language:
#: an evidence phrase names the client, and the name is a description, not a product's own.
_CLIENT_NAMES: Dict[str, str] = {
    entry["en"]: key for key, entry in MESSAGES.items()
    if key.startswith("plg.CLIENT-SIMULATION.client.")
}


def _translator(t: Optional[Translator]) -> Translator:
    return t if t is not None else Translator(DEFAULT_LANGUAGE, MESSAGES)


def _known(plugin_id: str) -> bool:
    """Whether the catalogue translates this plugin (a builtin one)."""
    return f"plg.{plugin_id}.name" in MESSAGES


def plugin_text(plugin: Plugin, field: str, literal: str, t: Optional[Translator]) -> str:
    """The plugin's ``field`` (name/description/remediation) in the reader's language when the
    catalogue has it, else the plugin's own literal."""
    key = f"plg.{plugin.id}.{field}"
    if key not in MESSAGES:
        return literal
    return _translator(t)(key)


def translate_evidence(plugin_id: str, items: Sequence[str], t: Optional[Translator]) -> List[str]:
    """Builtin evidence phrases in the reader's language; anything else (an algorithm name, a
    fingerprint, a third-party plugin's items) untouched."""
    if not _known(plugin_id):
        return list(items)
    tr = _translator(t)
    translated: List[str] = []
    for item in items:
        for pattern, key in _EVIDENCE_KEYS:
            match = pattern.match(item)
            if match:
                item = tr(key, **{name: tr(_CLIENT_NAMES[value]) if value in _CLIENT_NAMES
                                  else value for name, value in match.groupdict().items()})
                break
        translated.append(item)
    return translated


def _text(value: Any) -> str:
    """A field a plugin filled, as text: ``None`` is no words, never the word "None" (R21)."""
    return "" if value is None else str(value)


def _error_finding(plugin: Plugin, exc: BaseException, t: Optional[Translator]) -> Finding:
    # a plugin that calls sys.exit() tried to end the run: said so, never its bare exit code
    description = (_translator(t)("plg.exited") if isinstance(exc, SystemExit) else str(exc))
    return Finding(
        id=f"PLUGIN-ERROR-{plugin.id}",
        severity=Severity.INFO,
        title=finding_text(t, "PLUGIN-ERROR", "title", id=plugin.id),
        description=description,
        remediation=finding_text(t, "PLUGIN-ERROR", "remediation"),
    )


def run_plugins(
    results: Sequence[MailTargetResult], plugins: Sequence[Plugin],
    t: Optional[Translator] = None,
) -> None:
    """Run every per-service plugin on every reachable service. ``t`` is the run's translator:
    it puts the builtin plugins' words, and the runner's own findings (a failed or undetermined
    plugin), in the reader's language."""
    for result in results:
        for endpoint in result.endpoints:
            if not endpoint.reachable:
                continue
            view = ServerView.from_endpoint(endpoint, result)
            for plugin in plugins:
                if plugin.kind == "fleet":
                    continue  # a fleet check sees the whole scan; run_fleet handles it
                _run_one(plugin, view, endpoint, t)


def _run_one(
    plugin: Plugin, view: ServerView, endpoint: EndpointResult,
    t: Optional[Translator] = None,
) -> None:
    try:
        outcome = cast(Any, plugin.check)(view)
        _record(plugin, outcome, endpoint, t)
    except (Exception, SystemExit) as exc:  # a broken plugin must not break the scan
        # This covers both check() and _record(): a plugin that returns, say, a Detected with an
        # unknown severity string would otherwise raise inside _record and abort the whole scan,
        # dropping every later plugin, endpoint and the fleet phase -- breaking the isolation the
        # module promises. Reported as a finding that names the plugin, and the scan continues;
        # a sys.exit() in it too, which used to end the run with no report (R23-mail-10).
        endpoint.findings.append(_error_finding(plugin, exc, t))


def _record(
    plugin: Plugin, outcome: Any, endpoint: EndpointResult, t: Optional[Translator] = None,
) -> None:
    if outcome is None or outcome is False:
        return

    name = plugin_text(plugin, "name", plugin.name, t)
    if isinstance(outcome, Undetermined):
        needs = ", ".join(texts(outcome.needs)) or _translator(t)("plg.needs_more_data")
        endpoint.findings.append(
            Finding(
                id=f"{plugin.id}-UNDETERMINED",
                severity=Severity.INFO,
                title=finding_text(t, "PLUGIN-UNDETERMINED", "title", name=name),
                description=finding_text(t, "PLUGIN-UNDETERMINED", "description", needs=needs),
                remediation=finding_text(t, "PLUGIN-UNDETERMINED", "remediation", needs=needs),
            )
        )
        return

    if isinstance(outcome, Detected):
        severity = Severity(outcome.severity) if outcome.severity else plugin.severity
        evidence = translate_evidence(plugin.id, texts(outcome.evidence), t)
        note = f" {outcome.note}" if outcome.note else ""
    else:  # any other truthy value (e.g. True): affected, no evidence
        severity = plugin.severity
        evidence = []
        note = ""

    description = plugin_text(plugin, "description", plugin.description, t) + note
    remediation = plugin_text(plugin, "remediation", plugin.remediation, t)
    if plugin.kind == "vulnerability":
        endpoint.vulnerabilities.append(
            VulnerabilityMatch(
                id=plugin.id,
                name=name,
                severity=severity,
                description=description,
                remediation=remediation,
                references=list(plugin.references),
                evidence=evidence,
            )
        )
    else:
        endpoint.findings.append(
            Finding(
                id=plugin.id,
                severity=severity,
                title=name,
                description=description,
                remediation=remediation,
                items=evidence,
                references=list(plugin.references),
            )
        )


def _fleet_findings(
    plugin: Plugin, returned: Any, known: Set[str], t: Optional[Translator],
) -> List[Tuple[str, Finding]]:
    """What a fleet check returned, as ``(service, finding)`` pairs: a :class:`ForTarget` naming
    a service of this scan, with its finding -- or, for anything else it carries, the plugin's
    own finding. A finding it built is taken field by field as text, so a plugin that put a
    number where words go is not a traceback in a report (R20)."""
    found: List[Tuple[str, Finding]] = []
    for outcome in returned if isinstance(returned, list) else [returned]:
        if not isinstance(outcome, ForTarget) or outcome.target not in known:
            continue
        given = outcome.finding
        if isinstance(given, Finding):
            finding = Finding(
                id=_text(given.id),
                severity=given.severity if isinstance(given.severity, Severity)
                else plugin.severity,
                title=_text(given.title),
                description=_text(given.description),
                remediation=_text(given.remediation),
                items=texts(given.items),
                references=texts(given.references),
            )
        else:
            finding = Finding(
                id=plugin.id,
                severity=plugin.severity,
                title=plugin.name,
                description=plugin.description,
                remediation=plugin.remediation,
                references=list(plugin.references),
            )
        if finding.id == plugin.id:
            # the plugin's own finding: its words are the plugin's, so the overlay applies
            finding.title = plugin_text(plugin, "name", finding.title, t)
            finding.description = plugin_text(plugin, "description", finding.description, t)
            finding.remediation = plugin_text(plugin, "remediation", finding.remediation, t)
            finding.items = translate_evidence(plugin.id, finding.items, t)
        found.append((outcome.target, finding))
    return found


def run_fleet(
    plugins: Sequence[Plugin], fleet: FleetView, t: Optional[Translator] = None,
) -> Dict[str, List[Finding]]:
    """Run the fleet checks, returning findings keyed by service address.

    Separate from :func:`run_plugins` because it happens at a different time:
    after every service, once, over all of them. A fleet check returns
    :class:`ForTarget` values saying which service each finding belongs to; one
    naming a service the scan never produced is dropped rather than invented, and
    a fleet check that raises becomes a finding on the first service, never a dead
    scan. ``t`` translates the builtin fleet plugins' words as :func:`run_plugins` does.
    """
    by_target: Dict[str, List[Finding]] = {}
    known = {server.target for server in fleet.servers}

    for plugin in plugins:
        if plugin.kind != "fleet":
            continue
        try:
            found = _fleet_findings(plugin, cast(Any, plugin.check)(fleet), known, t)
        except (Exception, SystemExit) as exc:  # a broken plugin, or what it returned, must
            # not break the scan -- not even one that calls sys.exit() (R23-mail-10)
            if fleet.servers:
                by_target.setdefault(fleet.servers[0].target, []).append(
                    _error_finding(plugin, exc, t))
            continue
        for target, finding in found:
            by_target.setdefault(target, []).append(finding)
    return by_target
