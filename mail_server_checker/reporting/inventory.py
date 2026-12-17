"""Cryptographic inventory, in the shape an auditor asks for.

PCI DSS v4.0.1 requirement 12.3.3 is not a scan; it is a document. From 31 March 2025 an
assessed entity has to keep an inventory of the cipher suites and protocols in use, review
it at least every twelve months, watch for algorithms losing their standing, and hold a
written plan for replacing them.

A scan already collects every fact that inventory needs -- which protocol versions, cipher
suites, groups and signature algorithms each mail service offers, which certificate it
presents, and what the policy thinks of each one. What was missing was the framing: an
auditor wants one document listing the estate's cryptography, not a report per MX to collate
by hand.

The output is Markdown so it can be pasted into a compliance system, printed, or committed
next to the evidence from other tools, in the reader's language. Nothing here is a new
judgement: every standing comes from the policy file, so an inventory produced today and one
produced after the next policy update differ exactly where the industry's view of an
algorithm has changed, which is the review this requirement is really asking for. The
sibling checkers write the same document for SSH and for web servers.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
from typing import Dict, List, Sequence, Set, Tuple

from .. import PRODUCT_NAME, __version__, sanitize
from ..assessment import config_flavour, unmeasured_label, unmeasured_reason
from ..i18n import Translator
from ..models import (
    AlgorithmAssessment,
    Category,
    ComplianceStatus,
    EndpointResult,
    MailScanReport,
    PostQuantumStatus,
)
from ..policy import shown_name
from .common import (
    class_name,
    grade_label,
    named,
    noun,
    sentence_case,
    service_error_text,
    target_error_text,
    unjudged_profiles,
    upper_first,
)

__all__ = ["render"]

#: The algorithm classes the inventory lists, in report order (the certificate has its own
#: section: it is one key per service, not a list the server negotiates from).
_CLASSES = ("protocol", "cipher", "group", "signature")

#: The standings that need somebody to act, worst first.
_ACTION = (Category.INSECURE, Category.WEAK, Category.UNKNOWN)

_READY = (PostQuantumStatus.READY, PostQuantumStatus.ENFORCED)


def _service(endpoint: EndpointResult) -> str:
    return f"{endpoint.host}:{endpoint.port}"


class _Markup(str):
    """A cell this renderer already wrote as Markdown (a code span): kept as it is."""


def _code(value: str) -> _Markup:
    """``value`` as an inline code span: its text made safe (:mod:`..sanitize`), a backtick in
    it (which would end the span) made a quote, and the table separator escaped."""
    safe = sanitize.text(value).replace("`", "'").replace("|", "\\|")
    return _Markup(f"`{safe}`")


def _table(rows: Sequence[Sequence[str]], headers: Sequence[str]) -> List[str]:
    """A Markdown table. Every cell is plain text escaped for Markdown and HTML (a name from DNS
    can carry ``<img onerror=...>``, ``[x](javascript:...)``, a ``|`` or a line break), unless
    this renderer wrote it as a code span (:func:`_code`)."""
    lines = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    for row in rows:
        lines.append("| " + " | ".join(
            cell if isinstance(cell, _Markup) else sanitize.markdown_cell(cell) for cell in row
        ) + " |")
    return lines


def _where_used(services: Set[str], total: int, t: Translator) -> str:
    """Which services offer something: all of them, or their names with the common cap and
    "and N more" (:func:`common.named`)."""
    if len(services) == total:
        return t("inv.where_only") if total == 1 else t("inv.where_all", n=total)
    return named(sorted(services), t)


def _standing(algorithm: AlgorithmAssessment, t: Translator) -> str:
    """How an assessor should read an algorithm's standing under the policy."""
    text = t(f"inv.standing.{algorithm.category.value}")
    if "post-quantum" in algorithm.tags or "hybrid-pq" in algorithm.tags:
        text += t("inv.post_quantum_mark")
    return text


_Inventory = Dict[str, Dict[str, Tuple[AlgorithmAssessment, Set[str]]]]


def _collect(endpoints: Sequence[EndpointResult]) -> _Inventory:
    """Algorithm -> (how the policy judged it, services offering it), grouped by class."""
    inventory: _Inventory = defaultdict(dict)
    for endpoint in endpoints:
        for cls in endpoint.classes:
            if cls.key not in _CLASSES:
                continue
            for algorithm in cls.algorithms:
                entry = inventory[cls.key].get(algorithm.name)
                if entry is None:
                    inventory[cls.key][algorithm.name] = (algorithm, {_service(endpoint)})
                else:
                    entry[1].add(_service(endpoint))
    return inventory


def _date(timestamp: int) -> str:
    return datetime.fromtimestamp(timestamp, tz=timezone.utc).strftime("%Y-%m-%d")


def render(report: MailScanReport, t: Translator) -> str:
    """The cryptographic inventory of every mail service in ``report``, in ``t``'s language."""
    endpoints = [endpoint for result in report.results for endpoint in result.endpoints]
    scanned = [endpoint for endpoint in endpoints if endpoint.reachable]
    unreachable = [endpoint for endpoint in endpoints if not endpoint.reachable]
    # A service scanned only in part (SCAN-INCOMPLETE) is in scope but not inventoried: what
    # was not measured on it is absent from every list below, and an absence there must not
    # read as "not offered". So it is counted apart, named, and every section says so.
    partial = [endpoint for endpoint in scanned if endpoint.incomplete]
    partial_names = named([_service(endpoint) for endpoint in partial], t)
    # A target that could not be scanned whole (its MX lookup, an MX or SRV name, the domain
    # checks): what it left out is in no list below either (R3-04).
    failed = [result for result in report.results if result.error]
    total = len(scanned)
    inventory = _collect(scanned)
    # the bundled policy marked as the default, in the reader's language (R23-mail-12)
    name = report.policy.get("name", "")
    policy = " ".join(part for part in (
        shown_name(name, report.policy.get("source", ""), t) if name else "",
        report.policy.get("version", "")) if part)

    lines: List[str] = [f"# {t('inv.title')}", "", t("inv.intro"), ""]
    lines += _table([
        [t("inv.f.scope"), t("inv.v.scope")],
        [t("inv.f.inventoried"), str(total - len(partial))],
        [t("inv.f.incomplete"), str(len(partial))],
        [t("inv.f.unreachable"), str(len(unreachable))],
        [t("inv.f.target_errors"), str(len(failed))],
        [t("inv.f.compiled"), report.scanned_at or "-"],
        [t("inv.f.method"), t("inv.v.method")],
        [t("inv.f.tool"), f"{PRODUCT_NAME} {__version__}"],
        [t("inv.f.policy"), policy or "-"],
        [t("inv.f.review"), t("inv.v.review")],
    ], [t("inv.h.field"), t("inv.h.value")])

    if unreachable:
        lines += ["", f"### {t('inv.exclusions')}", "", t("inv.exclusions_intro"), ""]
        lines += _table(
            [[_service(endpoint), endpoint.protocol,
              sentence_case(service_error_text(endpoint, t))]
             for endpoint in unreachable],
            [t("inv.h.service"), t("inv.h.protocol"), t("inv.h.why")],
        )

    if failed:
        lines += ["", f"### {t('inv.target_errors')}", "", t("inv.target_errors_intro"), ""]
        lines += _table([[result.target.raw,
                          sentence_case(target_error_text(result.error or "", t))]
                         for result in failed],
                        [t("inv.h.target"), t("inv.h.why")])

    if partial:
        lines += ["", f"### {t('inv.partial')}", "", t("inv.partial_intro"), ""]
        lines += _table(
            [[_service(endpoint), endpoint.protocol, sentence_case(
                ", ".join(f"{unmeasured_label(t, item)} ({unmeasured_reason(t, endpoint, item)})"
                          for item in endpoint.unmeasured)
                or t("rep.unmeasured.unspecified"))]
             for endpoint in partial],
            [t("inv.h.service"), t("inv.h.protocol"), t("inv.h.unmeasured")],
        )

    lines += ["", f"## 1. {t('inv.s1')}", "", t("inv.s1_intro"), ""]
    lines += _table(
        [[
            _service(endpoint),
            endpoint.protocol + (" (TLS)" if endpoint.implicit_tls else " (STARTTLS)"),
            config_flavour(endpoint)[1] or t("inv.unknown"),
            grade_label(endpoint, t) or "-",
            t("inv.yes") if endpoint.post_quantum in _READY else t("inv.no"),
        ] for endpoint in scanned],
        [t("inv.h.service"), t("inv.h.protocol"), t("inv.h.implementation"),
         t("inv.h.grade"), t("inv.h.pq")],
    )

    lines += ["", f"## 2. {t('inv.s2')}", "", t("inv.s2_intro"), ""]
    if partial:
        lines += [t("inv.partial_note", services=partial_names), ""]
    if not inventory:
        lines += [t("inv.nothing" if not scanned else "inv.nothing_measured"), ""]
    for key in _CLASSES:
        algorithms = inventory.get(key)
        if not algorithms:
            continue
        lines += [f"### {class_name(t, key).capitalize()}", "", t(f"inv.purpose.{key}"), ""]
        lines += _table(
            [[_code(name), _standing(algorithm, t), _where_used(services, total, t)]
             for name, (algorithm, services) in sorted(algorithms.items())],
            [t("inv.h.algorithm"), t("inv.h.standing"), t("inv.h.where")],
        )
        lines.append("")

    certificates = [
        (endpoint, endpoint.certificate.leaf) for endpoint in scanned
        if endpoint.certificate is not None and endpoint.certificate.leaf is not None
    ]
    if certificates:
        lines += [f"### {class_name(t, 'certificate').capitalize()}", "",
                  t("inv.purpose.certificate"), ""]
        lines += _table(
            [[
                _service(endpoint),
                " ".join(str(part) for part in (leaf.key_type, leaf.key_bits or leaf.curve)
                         if part) or "-",
                _code(leaf.signature_algorithm) if leaf.signature_algorithm else "-",
                _date(leaf.not_after) if leaf.not_after is not None else "-",
            ] for endpoint, leaf in certificates],
            [t("inv.h.service"), t("inv.h.key"), t("inv.h.signature"), t("inv.h.expires")],
        )
        lines.append("")

    lines += [f"## 3. {t('inv.s3')}", ""]
    if partial:
        lines += [t("inv.partial_note", services=partial_names), ""]
    problems = [
        (algorithm, key, services)
        for key, algorithms in inventory.items()
        for algorithm, services in algorithms.values()
        if algorithm.category in _ACTION
    ]
    if problems:
        # Worst first: an assessor should not have to read to the bottom.
        problems.sort(key=lambda row: (_ACTION.index(row[0].category), row[0].name))
        lines += _table(
            [[_code(algorithm.name), upper_first(class_name(t, key)), _standing(algorithm, t),
              algorithm.notes or "-", _where_used(services, total, t)]
             for algorithm, key, services in problems],
            [t("inv.h.algorithm"), t("inv.h.class"), t("inv.h.standing"),
             t("inv.h.reason"), t("inv.h.where")],
        )
    else:
        lines.append(t("inv.no_action_measured" if partial else "inv.no_action"))
    lines.append("")

    ready = sorted(_service(endpoint) for endpoint in scanned if endpoint.post_quantum in _READY)
    services = noun(t, "service", total)
    # A service scanned in part that showed no hybrid group may simply not have had its groups
    # measured: it is "not measured", not "not ready".
    unmeasured_pq = sum(1 for endpoint in partial if endpoint.post_quantum not in _READY)
    lines += [f"## 4. {t('inv.s4')}", "", t("inv.s4_intro"), "",
              f"- {t('inv.pq_ready', n=len(ready), total=total, noun=services)}",
              "- " + t("inv.pq_not_ready", n=total - len(ready) - unmeasured_pq, total=total,
                       noun=services)]
    if unmeasured_pq:
        lines.append(f"- {t('inv.pq_unmeasured', n=unmeasured_pq, total=total, noun=services)}")
    lines.append("")
    if ready and len(ready) < total:
        lines += [t("inv.pq_ready_list",
                    services=named([sanitize.markdown_cell(name) for name in ready], t)), ""]

    lines += [f"## 5. {t('inv.s5')}", "", t("inv.s5_intro"), "", t("inv.s5_steps"), ""]
    actions: Dict[str, Set[str]] = defaultdict(set)
    for endpoint in scanned:
        for finding in endpoint.findings:
            if finding.remediation:
                actions[finding.remediation].add(_service(endpoint))
    if actions:
        lines += [f"### {t('inv.outstanding')}", ""]
        lines += _table(
            [[action, _where_used(services, total, t)]
             for action, services in sorted(actions.items())],
            [t("inv.h.action"), t("inv.h.services")],
        )
        lines.append("")

    lines += _conformance(scanned, t, unjudged_profiles(report))
    lines += ["---", "", t("inv.footer", tool=f"{PRODUCT_NAME} {__version__}"), ""]
    return "\n".join(lines)


def _conformance(endpoints: Sequence[EndpointResult], t: Translator,
                 unjudged: Sequence[Tuple[str, str]] = ()) -> List[str]:
    """Each evaluated profile: how many services meet it, fail it, or could not be judged;
    and, named with why, each one asked for that no target could be judged on (rule 32)."""
    counts: Dict[str, Dict[ComplianceStatus, List[str]]] = {}
    names: Dict[str, Tuple[str, str]] = {}
    for endpoint in endpoints:
        for outcome in endpoint.compliance:
            names.setdefault(outcome.profile_id, (outcome.name, outcome.authority))
            by_status = counts.setdefault(outcome.profile_id, defaultdict(list))
            by_status[outcome.status].append(_service(endpoint))
    if not counts and not unjudged:
        return []
    lines = [f"## {t('inv.conformance')}", ""] + ([t(
        "rep.notice.profiles_unassessed",
        items=named([f"{name} ({pid})" for pid, name in unjudged], t)), ""] if unjudged else [])
    return lines + (_conformance_table(counts, names, t) if counts else [])


def _conformance_table(counts: Dict[str, Dict[ComplianceStatus, List[str]]],
                       names: Dict[str, Tuple[str, str]], t: Translator) -> List[str]:
    """The table of the profiles judged, and who fails each."""
    lines = _table(
        [[
            names[profile_id][0], names[profile_id][1],
            str(len(by_status[ComplianceStatus.PASS])),
            str(len(by_status[ComplianceStatus.FAIL])),
            str(len(by_status[ComplianceStatus.NOT_ASSESSED])),
        ] for profile_id, by_status in sorted(counts.items())],
        [t("inv.h.profile"), t("inv.h.authority"), t("inv.h.conform"), t("inv.h.fail"),
         t("inv.h.not_assessed")],
    )
    lines.append("")
    for profile_id, by_status in sorted(counts.items()):
        failed = by_status[ComplianceStatus.FAIL]
        if failed:
            lines.append("- " + t("inv.not_met_by", profile=names[profile_id][0],
                                  services=named([_code(s) for s in sorted(failed)], t)))
    if any(by_status[ComplianceStatus.FAIL] for by_status in counts.values()):
        lines.append("")
    return lines
