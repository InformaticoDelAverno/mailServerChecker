"""Matching known vulnerabilities against what a server was seen to offer.

The detection is data, never code: each entry in the policy carries a small tree
of conditions -- a protocol version is supported, an offered cipher suite has a
shape-tag -- combined with all/any/not. Adding a vulnerability is adding an entry
to ``algorithms.json``; this module only evaluates the tree that is already
there. Detections that need an active probe or a protocol the tool does not yet
speak live in later phases, not here.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from .i18n import DEFAULT_LANGUAGE, Translator
from .messages import MESSAGES
from .models import EndpointResult, Severity, VulnerabilityMatch, protocol_name
from .remediation import finding_text
from .software import Software, compare_debian, compare_versions, parse_greeting
from .tls.constants import cipher_suite_tags

#: Who a policy vulnerability may be about (``affects``); only ``server`` weighs on a grade.
AFFECTS = ("server", "client", "local")

#: What would settle an undetermined match, as the catalogue key suffix (``vuln.needs.*``).
NEED_REVISION = "package_revision"
NEED_DISTRIBUTION_DATA = "distribution_data"
NEED_CONFIG = "server_config"


@dataclass
class _Context:
    """What one detection tree is evaluated against, and what the evaluation learnt."""

    supported: set
    cipher_tags: Dict[str, List[str]]
    software: Optional[Software]
    used_version: bool = False
    distribution_checked: bool = False
    missing: List[str] = field(default_factory=list)

    def unavailable(self, what: str) -> None:
        if what not in self.missing:
            self.missing.append(what)


def evaluate(
    result: EndpointResult, definitions: List[Dict[str, Any]],
    t: Optional[Translator] = None,
) -> List[VulnerabilityMatch]:
    """Every vulnerability whose detection tree matches this result.

    A version rule that the greeting's version falls in but the scan cannot settle -- a
    distribution package whose revision the greeting does not carry (distributions backport
    fixes without changing the upstream number), or a configuration the scan cannot read --
    is returned too, marked ``undetermined`` at informational severity: leaving it out would
    read as "checked, and fine", and calling it affected would be a guess.
    """
    supported = {protocol.id for protocol in result.protocols if protocol.supported}
    cipher_tags = {suite.name: cipher_suite_tags(suite.name) for suite in result.cipher_suites}
    software = parse_greeting(result.banner)

    matches: List[VulnerabilityMatch] = []
    for entry in definitions:
        context = _Context(supported, cipher_tags, software)
        detected, evidence = _match(entry["detection"], context)
        if not detected and not context.missing:
            continue
        severity = Severity(entry["severity"])
        description = entry.get("description", "")
        undetermined = not detected
        affects = entry.get("affects", "server")
        tr = t if t is not None else Translator(DEFAULT_LANGUAGE, MESSAGES)
        if affects != "server":
            # Said in every format, next to the vulnerability: it is listed for awareness and
            # does not weigh on this service (VulnerabilityMatch.counts_against_the_server).
            description = f"{description} {tr(f'vuln.affects.{affects}')}".strip()
        if undetermined:
            caveat = tr("vuln.undetermined", severity=tr(f"rep.severity.{severity.value}"),
                        needs="; ".join(tr(f"vuln.needs.{need}") for need in context.missing))
            description = f"{description} {caveat}" if description else caveat
            severity = Severity.INFO
            evidence = [software.describe()] if software is not None else []
        matches.append(
            VulnerabilityMatch(
                id=entry["id"],
                name=entry["name"],
                severity=severity,
                description=description,
                remediation=entry.get("remediation", ""),
                references=list(entry.get("references", [])),
                evidence=sorted(set(evidence)),
                affects=affects,
                version_based=context.used_version,
                distribution_checked=context.distribution_checked and detected,
                undetermined=undetermined,
                needs=list(context.missing) if undetermined else [],
            )
        )
    return matches


def version_products(definitions: List[Dict[str, Any]]) -> List[str]:
    """The products the policy's version rules name, in the order they first appear.

    The version-based checks cover only the advisories written into the policy, so whoever
    reads a listing or a report has to be told which products they reach -- and that, for
    each of them, the list is the tool's, not every vulnerability ever published."""
    products: List[str] = []

    def walk(condition: Dict[str, Any]) -> None:
        if "version" in condition:
            product = str(condition["version"].get("product", ""))
            if product and product not in products:
                products.append(product)
        for key in ("all", "any"):
            for sub in condition.get(key, []):
                walk(sub)
        if "not" in condition:
            walk(condition["not"])

    for entry in definitions:
        walk(entry.get("detection", {}))
    return products


def _in_windows(version: str, windows: List[Dict[str, str]]) -> bool:
    return any(
        compare_versions(version, str(window.get("introduced", "0"))) >= 0
        and (not window.get("fixed") or compare_versions(version, str(window["fixed"])) < 0)
        for window in windows
    )


def _version(condition: Dict[str, Any], context: _Context) -> Tuple[bool, List[str]]:
    """The greeting's software falls in an affected window -- and, when it carries a Debian
    package revision, that revision is older than the release's fixed one.

    ``distributions`` maps a release (``debian12``) to the first fixed package version, or to
    ``null`` when the distribution declined to fix it. A version in the window with no
    revision, or a release the table does not list, is undetermined, never "affected": the
    upstream number alone cannot tell a vulnerable build from a patched package.
    """
    software = context.software
    if software is None or software.product.lower() != str(condition["product"]).lower():
        return (False, [])
    if not _in_windows(software.version, list(condition["affected"])):
        return (False, [])
    context.used_version = True
    table: Dict[str, Optional[str]] = dict(condition.get("distributions", {}))
    release = software.release
    if not release:
        context.unavailable(NEED_REVISION)
        return (False, [])
    if release not in table:
        context.unavailable(NEED_DISTRIBUTION_DATA)
        return (False, [])
    fixed = table[release]
    if fixed is not None and compare_debian(software.package_version, fixed) >= 0:
        return (False, [])
    context.distribution_checked = True
    return (True, [software.describe()])


def _match(condition: Dict[str, Any], context: _Context) -> Tuple[bool, List[str]]:
    if "protocol" in condition:
        protocol = condition["protocol"]
        hit = protocol in context.supported
        # The evidence names the version as a reader knows it (TLS 1.0, not tls1_0).
        return (hit, [protocol_name(protocol)] if hit else [])

    if "cipher_tag" in condition:
        tag = condition["cipher_tag"]
        hits = [name for name, tags in context.cipher_tags.items() if tag in tags]
        return (bool(hits), hits)

    if "version" in condition:
        return _version(condition["version"], context)

    if "needs_config" in condition:
        # A precondition only the server's configuration shows (a build option, an
        # expansion applied to attacker data): the scan cannot read it, so the rule can at
        # best be undetermined -- reached only when the conditions before it held.
        context.unavailable(NEED_CONFIG)
        return (False, [])

    if "all" in condition:
        evidence: List[str] = []
        for sub in condition["all"]:
            matched, found = _match(sub, context)
            if not matched:
                return (False, [])
            evidence.extend(found)
        return (True, evidence)

    if "any" in condition:
        evidence = []
        matched_any = False
        for sub in condition["any"]:
            matched, found = _match(sub, context)
            if matched:
                matched_any = True
                evidence.extend(found)
        return (matched_any, evidence)

    # The only remaining validated key is "not".
    matched, _found = _match(condition["not"], context)
    return (not matched, [])


#: The vulnerabilities only a crafted ``--active`` probe can establish, with the severity
#: and the references each one is reported with. Declared once because three callers need
#: them: the probes that find one, ``--list-vulnerabilities`` (and the MCP tool that runs it),
#: which would otherwise list only what the policy matches passively, and the tests that
#: hold the two in step. LOGJAM is the HIGH case (a group of 1024 bits or less); a group
#: between that and 2048 is the MEDIUM finding WEAK-DH instead.
ACTIVE_PROBE_VULNERABILITIES: Dict[str, Tuple[Severity, Tuple[str, ...]]] = {
    "HEARTBLEED": (Severity.CRITICAL, ("CVE-2014-0160",)),
    "CCS-INJECTION": (Severity.HIGH, ("CVE-2014-0224",)),
    "ROBOT": (Severity.HIGH, ("CVE-2017-13099",)),
    "INSECURE-RENEGOTIATION": (Severity.HIGH, ("CVE-2009-3555",)),
    "CLIENT-RENEGOTIATION": (Severity.LOW, ("CVE-2011-1473",)),
    "LOGJAM": (Severity.HIGH, ("CVE-2015-4000",)),
    "STARTTLS-INJECTION": (Severity.HIGH, ("CVE-2011-1575", "CVE-2021-38371")),
    "OPEN-RELAY": (Severity.CRITICAL, ("RFC 5321",)),
    "SMTP-VRFY-ENABLED": (Severity.LOW, ("RFC 5321",)),
    "SMTP-EXPN-ENABLED": (Severity.LOW, ("RFC 5321",)),
}

#: LOGJAM's prose names the size of the group it found; a listing has no group in hand,
#: so it says the bound the vulnerability is reported at.
_LOGJAM_BOUND = "≤1024"


def active_text(
    t: Optional[Translator], vuln_id: str, field: str, bits: object = None,
) -> str:
    """One text field of an active-probe vulnerability in ``t``'s language. LOGJAM's prose
    names the size of the group the probe found; without one (a listing) it says the bound
    the vulnerability is reported at instead."""
    if vuln_id == "LOGJAM":
        return finding_text(t, vuln_id, field, bits=_LOGJAM_BOUND if bits is None else bits)
    return finding_text(t, vuln_id, field)
