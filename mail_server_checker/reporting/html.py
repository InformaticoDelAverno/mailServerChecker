"""A single self-contained HTML file: no external fonts, scripts or styles.

Nothing is fetched when the report is opened, so it leaks nothing to the network
and works offline. It adapts to the reader's light or dark theme, prints cleanly,
and follows the same rich layout as the sibling tools: a summary of the whole run
(stat cards, the most widespread vulnerabilities, conformance by profile, a table
of every domain) followed by one collapsible card per domain -- its MX records,
DNS policies, domain findings and conformance -- with a sub-card per mail service
carrying the measured crypto facts, findings, vulnerabilities and conformance.

The dense per-service facts come from the same builder the text report uses
(:func:`mail_server_checker.reporting.text._endpoint_data_lines`), so the HTML
and the text report never diverge and nothing measured is hidden here.
"""

from __future__ import annotations

import html as _html
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence

from ..i18n import Translator
from ..models import (
    ComplianceResult,
    ComplianceStatus,
    EndpointResult,
    Finding,
    MailScanReport,
    MailTargetResult,
    Severity,
    Verdict,
    VulnerabilityMatch,
)
from .exploit import advice as _exploit_advice
from .text import _endpoint_data_lines, _policy_lines

__all__ = ["render"]

#: Worst-first severity order (the model has no shared constant for it).
_SEVERITY_ORDER = [
    Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO,
]

#: Verdict -> badge CSS class.
_VERDICT_CLASSES = {
    Verdict.SECURE: "recommended",
    Verdict.ACCEPTABLE: "acceptable",
    Verdict.WEAK: "weak",
    Verdict.INSECURE: "insecure",
    Verdict.UNKNOWN: "unknown",
    Verdict.ERROR: "unknown",
}

#: How bad each verdict is, so a domain can take the worst of its services.
_VERDICT_RANK = {
    Verdict.SECURE: 0,
    Verdict.ACCEPTABLE: 1,
    Verdict.UNKNOWN: 2,
    Verdict.ERROR: 3,
    Verdict.WEAK: 4,
    Verdict.INSECURE: 5,
}


_STYLE = """
:root {
  color-scheme: light dark;
  --bg: #f5f6f8;
  --surface: #ffffff;
  --surface-alt: #f0f2f5;
  --border: #d9dee5;
  --text: #1b1f24;
  --muted: #5c6773;
  --accent: #2563eb;
  --ok: #17803d;
  --ok-bg: #e7f6ec;
  --acceptable: #1d4ed8;
  --acceptable-bg: #e6edfe;
  --weak: #a35a00;
  --weak-bg: #fdf0dc;
  --insecure: #b3261e;
  --insecure-bg: #fbe6e4;
  --unknown: #6b3fa0;
  --unknown-bg: #f0e9f9;
  --info: #55606d;
  --info-bg: #eceff3;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #14171c;
    --surface: #1c2027;
    --surface-alt: #232830;
    --border: #333b46;
    --text: #e6e9ee;
    --muted: #9aa5b1;
    --accent: #7aa2f7;
    --ok: #4ade80; --ok-bg: #14301f;
    --acceptable: #7aa2f7; --acceptable-bg: #172136;
    --weak: #fbbf24; --weak-bg: #33260a;
    --insecure: #f87171; --insecure-bg: #3a1a18;
    --unknown: #c4a2f5; --unknown-bg: #271a38;
    --info: #9aa5b1; --info-bg: #242a32;
  }
}
* { box-sizing: border-box; }
body {
  margin: 0;
  padding: 0 1rem 4rem;
  background: var(--bg);
  color: var(--text);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto,
    "Helvetica Neue", Arial, sans-serif;
  font-size: 15px;
  line-height: 1.55;
}
.wrap { max-width: 1100px; margin: 0 auto; }
code, pre, .mono {
  font-family: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas,
    "Liberation Mono", monospace;
}
h1, h2, h3 { line-height: 1.25; margin: 0; }
h1 { font-size: 1.6rem; }
h2 { font-size: 1.2rem; margin-bottom: .75rem; }
h3 {
  font-size: .95rem;
  text-transform: uppercase;
  letter-spacing: .06em;
  color: var(--muted);
  margin-bottom: .5rem;
  margin-top: 1.25rem;
}
h4 { margin: 0; font-size: .95rem; }
a { color: var(--accent); }
header.page {
  padding: 2rem 0 1.25rem;
  border-bottom: 1px solid var(--border);
  margin-bottom: 1.5rem;
}
header.page .meta { color: var(--muted); font-size: .875rem; margin-top: .5rem; }
header.page .meta span { margin-right: 1.25rem; white-space: nowrap; }
section { margin-bottom: 2rem; }
.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 1.25rem;
  margin-bottom: 1.5rem;
}
.cards {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
  gap: .75rem;
  margin-bottom: 1.5rem;
}
.stat {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: .9rem 1rem;
}
.stat .value { font-size: 1.75rem; font-weight: 650; line-height: 1.1; }
.stat .label {
  color: var(--muted);
  font-size: .8rem;
  text-transform: uppercase;
  letter-spacing: .05em;
  margin-top: .2rem;
}
.table-scroll { overflow-x: auto; -webkit-overflow-scrolling: touch; }
table { border-collapse: collapse; width: 100%; font-size: .9rem; }
th, td {
  text-align: left;
  padding: .5rem .65rem;
  border-bottom: 1px solid var(--border);
  vertical-align: top;
}
th {
  font-size: .78rem;
  text-transform: uppercase;
  letter-spacing: .05em;
  color: var(--muted);
  font-weight: 600;
  white-space: nowrap;
}
tbody tr:last-child td { border-bottom: none; }
tbody tr:hover { background: var(--surface-alt); }
.badge {
  display: inline-block;
  padding: .1rem .5rem;
  border-radius: 999px;
  font-size: .74rem;
  font-weight: 650;
  letter-spacing: .03em;
  white-space: nowrap;
}
.badge.recommended { color: var(--ok); background: var(--ok-bg); }
.badge.acceptable { color: var(--acceptable); background: var(--acceptable-bg); }
.badge.weak { color: var(--weak); background: var(--weak-bg); }
.badge.insecure { color: var(--insecure); background: var(--insecure-bg); }
.badge.unknown { color: var(--unknown); background: var(--unknown-bg); }
.badge.informational, .badge.info { color: var(--info); background: var(--info-bg); }
.badge.critical { color: #fff; background: var(--insecure); }
.badge.high { color: var(--insecure); background: var(--insecure-bg); }
.badge.medium { color: var(--weak); background: var(--weak-bg); }
.badge.low { color: var(--acceptable); background: var(--acceptable-bg); }
.grade {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-width: 2.5rem;
  height: 2.5rem;
  border-radius: 8px;
  font-size: 1.25rem;
  font-weight: 700;
  padding: 0 .4rem;
}
.grade.g-Aplus, .grade.g-A { color: var(--ok); background: var(--ok-bg); }
.grade.g-B { color: var(--acceptable); background: var(--acceptable-bg); }
.grade.g-C, .grade.g-D { color: var(--weak); background: var(--weak-bg); }
.grade.g-E, .grade.g-F { color: #fff; background: var(--insecure); }
.grade.g-none { color: var(--info); background: var(--info-bg); }
details.profile { border: 1px solid var(--border); border-radius: 8px; margin-top: .6rem; }
details.profile > summary {
  cursor: pointer; padding: .6rem .9rem; display: flex; gap: .6rem;
  align-items: center; flex-wrap: wrap;
}
details.profile > summary::-webkit-details-marker { display: none; }
details.profile .conf-groups { padding: 0 .9rem .6rem; }
.conf-group { margin-top: .6rem; }
.conf-group h4 { color: var(--muted); font-size: .82rem; text-transform: uppercase; }
.conf-group ul { margin: .3rem 0; padding-left: 1.2rem; }
.target { margin-bottom: 1.5rem; }
.target > summary {
  cursor: pointer;
  list-style: none;
  padding: 1rem 1.25rem;
  display: flex;
  align-items: center;
  gap: 1rem;
  flex-wrap: wrap;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
}
.target[open] > summary { border-radius: 10px 10px 0 0; border-bottom: none; }
.target > summary::-webkit-details-marker { display: none; }
.target > summary:hover { background: var(--surface-alt); }
.target .name { font-size: 1.1rem; font-weight: 650; }
.target .sub { color: var(--muted); font-size: .85rem; }
.target .spacer { flex: 1 1 auto; }
.target .body {
  border: 1px solid var(--border);
  border-top: none;
  border-radius: 0 0 10px 10px;
  padding: 1.25rem;
  background: var(--surface);
}
.service {
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: .9rem 1rem;
  margin-top: 1rem;
  background: var(--surface-alt);
}
.service .head { display: flex; align-items: center; gap: .6rem; flex-wrap: wrap; }
.service .addr { font-weight: 650; }
pre.facts {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: .8rem 1rem;
  overflow-x: auto;
  font-size: .82rem;
  margin: .6rem 0;
  white-space: pre-wrap;
  overflow-wrap: anywhere;
}
.kv { margin: .4rem 0; }
.finding {
  border-left: 3px solid var(--border);
  padding: .1rem 0 .1rem .9rem;
  margin-bottom: 1rem;
}
.finding.critical, .finding.high { border-left-color: var(--insecure); }
.finding.medium { border-left-color: var(--weak); }
.finding.low { border-left-color: var(--acceptable); }
.finding.info { border-left-color: var(--info); }
.finding .title { font-weight: 650; margin-left: .4rem; }
.finding p { margin: .35rem 0; }
.finding .fix { color: var(--muted); }
.finding ul { margin: .35rem 0; padding-left: 1.2rem; }
.compliance { margin: .35rem 0; }
.poc {
  margin: .5rem 0 .2rem;
  padding: .5rem .7rem;
  border: 1px dashed var(--border);
  border-radius: 6px;
  background: var(--surface);
}
.poc-h {
  font-size: .74rem; text-transform: uppercase; letter-spacing: .05em;
  color: var(--muted); margin-bottom: .3rem;
}
.poc ul { margin: .3rem 0; padding-left: 1.2rem; }
.note { color: var(--muted); font-size: .85rem; }
.error { color: var(--insecure); font-weight: 600; }
ul.plain { margin: .4rem 0; padding-left: 1.2rem; }
footer {
  border-top: 1px solid var(--border);
  padding-top: 1rem;
  margin-top: 2rem;
  color: var(--muted);
  font-size: .82rem;
}
@media print {
  body { background: #fff; padding: 0; font-size: 11pt; }
  .card, .stat, .target > summary, .target .body, .service {
    border-color: #bbb; break-inside: avoid;
  }
  .target > summary { background: #fff; }
  details { display: block; }
  details > summary { list-style: none; }
}
"""

_SCRIPT = """
document.addEventListener('click', function (event) {
  var action = event.target && event.target.dataset ? event.target.dataset.action : null;
  if (!action) return;
  var open = action === 'expand';
  document.querySelectorAll('details.target').forEach(function (node) { node.open = open; });
});
"""


def _e(value: object) -> str:
    """HTML-escape any value."""
    return _html.escape(str(value), quote=True)


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-") or "target"


def _grade_class(grade: str) -> str:
    if not grade:
        return "g-none"
    return "g-" + grade.replace("+", "plus")


def _badge(text: str, css_class: str) -> str:
    return f'<span class="badge {_e(css_class)}">{_e(text)}</span>'


def _stat(t: Translator, value: object, label_key: str, css_class: str = "") -> str:
    style = f' style="color: var(--{css_class})"' if css_class else ""
    return (
        f'<div class="stat"><div class="value"{style}>{_e(value)}</div>'
        f'<div class="label">{_e(t(label_key))}</div></div>'
    )


def _conf_group(t: Translator, label_key: str, names: List[str], css_class: str) -> str:
    if not names:
        return ""
    items = "".join(f"<li>{_e(name)}</li>" for name in names)
    return (
        f'<div class="conf-group"><h4>{_e(t(label_key))} '
        f'{_badge(str(len(names)), css_class)}</h4><ul>{items}</ul></div>'
    )


def _domain_verdict(result: MailTargetResult) -> Verdict:
    """The worst verdict among a domain's services (ERROR if it never resolved)."""
    if not result.endpoints:
        return Verdict.ERROR if result.error else Verdict.UNKNOWN
    return max((e.verdict for e in result.endpoints), key=lambda v: _VERDICT_RANK[v])


# --------------------------------------------------------------------------- #
# Whole-run summary
# --------------------------------------------------------------------------- #


@dataclass
class _Stats:
    domains: int = 0
    services: int = 0
    reachable: int = 0
    secure: int = 0
    need_action: int = 0
    vulnerable: int = 0
    scores: List[int] = field(default_factory=list)
    by_vuln: Counter[str] = field(default_factory=Counter)

    @property
    def average_score(self) -> Optional[float]:
        return round(sum(self.scores) / len(self.scores), 1) if self.scores else None


def _collect_stats(report: MailScanReport) -> _Stats:
    stats = _Stats(domains=len(report.results))
    for result in report.results:
        for endpoint in result.endpoints:
            stats.services += 1
            if endpoint.reachable:
                stats.reachable += 1
            if endpoint.verdict is Verdict.SECURE:
                stats.secure += 1
            if endpoint.verdict in (Verdict.WEAK, Verdict.INSECURE):
                stats.need_action += 1
            if endpoint.vulnerabilities:
                stats.vulnerable += 1
            if endpoint.score is not None:
                stats.scores.append(endpoint.score.final_score)
            for vuln in endpoint.vulnerabilities:
                stats.by_vuln[vuln.id] += 1
    return stats


@dataclass
class _ProfileAgg:
    name: str
    authority: str
    edition: str
    passed: List[str] = field(default_factory=list)
    failed: List[str] = field(default_factory=list)
    not_assessed: List[str] = field(default_factory=list)
    offenders: Dict[str, List[str]] = field(default_factory=dict)


def _aggregate_profiles(report: MailScanReport) -> Dict[str, _ProfileAgg]:
    """profile_id -> aggregate over both domain-level and service-level conformance."""
    profiles: Dict[str, _ProfileAgg] = {}

    def record(subject: str, entry: ComplianceResult) -> None:
        agg = profiles.get(entry.profile_id)
        if agg is None:
            agg = _ProfileAgg(entry.name or entry.profile_id, entry.authority, entry.edition)
            profiles[entry.profile_id] = agg
        if entry.status is ComplianceStatus.PASS:
            agg.passed.append(subject)
        elif entry.status is ComplianceStatus.NOT_ASSESSED:
            agg.not_assessed.append(subject)
        else:
            agg.failed.append(subject)
            offenders = sorted({v.subject for v in entry.violations if v.subject})
            if offenders:
                agg.offenders[subject] = offenders

    for result in report.results:
        for entry in result.compliance:
            record(result.target.raw, entry)
        for endpoint in result.endpoints:
            for entry in endpoint.compliance:
                record(f"{endpoint.host}:{endpoint.port}", entry)
    return profiles


def _conformance_by_profile(report: MailScanReport, t: Translator) -> str:
    profiles = _aggregate_profiles(report)
    if not profiles:
        return ""
    blocks = []
    for agg in profiles.values():
        assessed = len(agg.passed) + len(agg.failed)
        css_class = "recommended" if not agg.failed and agg.passed else (
            "insecure" if not agg.passed else "acceptable"
        )
        meta = f" &middot; {_e(agg.authority)}" if agg.authority else ""
        edition = f' <span class="mono">{_e(agg.edition)}</span>' if agg.edition else ""
        fail_group = ""
        if agg.failed:
            items = "".join(
                f"<li>{_e(server)}"
                + (
                    ': <span class="mono">' + _e(", ".join(agg.offenders[server])) + "</span>"
                    if agg.offenders.get(server)
                    else ""
                )
                + "</li>"
                for server in agg.failed
            )
            fail_group = (
                '<div class="conf-group"><h4>'
                f'{_e(t("rep.html.conf_fail"))} {_badge(str(len(agg.failed)), "insecure")}'
                f"</h4><ul>{items}</ul></div>"
            )
        groups = (
            _conf_group(t, "rep.html.conf_conform", agg.passed, "recommended")
            + fail_group
            + _conf_group(t, "rep.html.conf_not_assessed", agg.not_assessed, "weak")
        )
        badge = _badge(
            t("rep.html.conf_summary", passed=len(agg.passed), total=assessed), css_class
        )
        blocks.append(
            f'<details class="profile"><summary>{_e(agg.name)}{meta}{edition} '
            f'{badge}</summary><div class="conf-groups">{groups}</div></details>'
        )
    return (
        f'<div class="card"><h2>{_e(t("rep.html.conformance_heading"))}</h2>'
        f'<p class="note">{_e(t("rep.html.conformance_intro"))}</p>'
        f'{"".join(blocks)}</div>'
    )


def _summary_section(report: MailScanReport, t: Translator) -> str:
    stats = _collect_stats(report)
    cards = [
        _stat(t, stats.domains, "rep.html.stat_domains"),
        _stat(t, f"{stats.reachable}/{stats.services}", "rep.html.stat_reachable"),
        _stat(t, stats.secure, "rep.html.stat_secure", "ok"),
        _stat(t, stats.need_action, "rep.html.stat_need_action", "insecure"),
        _stat(t, stats.vulnerable, "rep.html.stat_vulnerable", "insecure"),
        _stat(
            t,
            stats.average_score if stats.average_score is not None else "-",
            "rep.html.stat_avg_score",
        ),
    ]

    widespread = ""
    if stats.by_vuln:
        rows = "".join(
            f'<tr><td class="mono">{_e(identifier)}</td>'
            f"<td>{_e(t('rep.html.count_of', count=count, total=stats.services))}</td></tr>"
            for identifier, count in stats.by_vuln.most_common(10)
        )
        widespread = (
            f'<div class="card"><h2>{_e(t("rep.html.widespread_heading"))}</h2>'
            '<div class="table-scroll"><table>'
            f"<thead><tr><th>{_e(t('rep.html.col_identifier'))}</th>"
            f"<th>{_e(t('rep.html.col_services'))}</th></tr></thead>"
            f"<tbody>{rows}</tbody></table></div></div>"
        )

    target_rows = []
    for result in report.results:
        anchor = _slug(result.target.raw)
        verdict = _domain_verdict(result)
        services = len(result.endpoints)
        findings = len(result.findings) + sum(len(e.findings) for e in result.endpoints)
        target_rows.append(
            "<tr>"
            f'<td><a href="#{_e(anchor)}">{_e(result.target.raw)}</a></td>'
            f"<td>{_e(services)}</td>"
            f"<td>{_badge(verdict.value, _VERDICT_CLASSES[verdict])}</td>"
            f"<td>{_e(findings)}</td>"
            "</tr>"
        )

    return (
        '<section id="summary">'
        f'<div class="cards">{"".join(cards)}</div>'
        f"{widespread}"
        f"{_conformance_by_profile(report, t)}"
        f'<div class="card"><h2>{_e(t("rep.html.all_targets"))}</h2>'
        '<div class="table-scroll"><table>'
        f"<thead><tr><th>{_e(t('rep.html.col_domain'))}</th>"
        f"<th>{_e(t('rep.html.col_services'))}</th><th>{_e(t('rep.html.col_verdict'))}</th>"
        f"<th>{_e(t('rep.html.col_findings'))}</th></tr></thead>"
        f"<tbody>{''.join(target_rows)}</tbody></table></div></div></section>"
    )


# --------------------------------------------------------------------------- #
# Findings / vulnerabilities / conformance blocks (shared shapes)
# --------------------------------------------------------------------------- #


@dataclass
class _PoCContext:
    """What the verify/exploit probes need to name the target: the domain for the DNS
    records, and the host/port/protocol for the mail session."""

    domain: str
    host: str = ""
    port: int = 25
    proto: str = "smtp"
    starttls: bool = True
    selector: Optional[str] = None


def _poc_html(finding: Finding, ctx: _PoCContext, t: Translator) -> str:
    """The verify/exploit commands and the secure-config advice for a finding, if any."""
    adv = _exploit_advice(
        finding.id, domain=ctx.domain, host=ctx.host, port=ctx.port,
        proto=ctx.proto, starttls=ctx.starttls, selector=ctx.selector,
    )
    if adv is None:
        return ""
    commands = "\n".join(probe.command for probe in adv.probes)
    notes = "".join(f"<li>{_e(t(probe.note_key))}</li>" for probe in adv.probes)
    return (
        '<div class="poc">'
        f'<div class="poc-h">{_e(t("rep.html.poc_heading"))} &middot; {_e(adv.mechanism)}</div>'
        f'<pre class="facts">{_e(commands)}</pre>'
        f'<ul class="plain">{notes}</ul>'
        f'<p class="note"><strong>{_e(t("rep.html.secure_config"))}:</strong> '
        f"{_e(t(adv.fix_key))}</p>"
        "</div>"
    )


def _findings_block(
    findings: Sequence[Finding], heading_key: str, t: Translator, ctx: _PoCContext,
) -> str:
    if not findings:
        return ""
    blocks = []
    for finding in sorted(findings, key=lambda f: _SEVERITY_ORDER.index(f.severity)):
        severity = finding.severity.value
        items = ""
        if finding.items:
            items = "<ul>" + "".join(f"<li>{_e(item)}</li>" for item in finding.items) + "</ul>"
        fix = (
            f'<p class="fix"><strong>{_e(t("rep.html.fix_label"))}</strong> '
            f"{_e(finding.remediation)}</p>"
            if finding.remediation
            else ""
        )
        references = (
            f'<p class="note">{_e(t("rep.html.see_label"))} {_e(", ".join(finding.references))}</p>'
            if finding.references
            else ""
        )
        description = f"<p>{_e(finding.description)}</p>" if finding.description else ""
        poc = _poc_html(finding, ctx, t)
        blocks.append(
            f'<div class="finding {_e(severity)}">'
            f'{_badge(severity, severity)}'
            f'<span class="title">{_e(finding.title)}</span>'
            f"{description}{items}{fix}{references}{poc}</div>"
        )
    return f"<h3>{_e(t(heading_key))}</h3>" + "".join(blocks)


def _vulnerabilities_block(vulns: Sequence[VulnerabilityMatch], t: Translator) -> str:
    if not vulns:
        return ""
    blocks = []
    for match in sorted(vulns, key=lambda m: _SEVERITY_ORDER.index(m.severity)):
        evidence = ""
        if match.evidence:
            evidence = "<ul>" + "".join(f"<li>{_e(item)}</li>" for item in match.evidence) + "</ul>"
        fix = (
            f'<p class="fix"><strong>{_e(t("rep.html.fix_label"))}</strong> '
            f"{_e(match.remediation)}</p>"
            if match.remediation
            else ""
        )
        references = (
            f'<p class="note">{_e(t("rep.html.see_label"))} {_e(", ".join(match.references))}</p>'
            if match.references
            else ""
        )
        description = f"<p>{_e(match.description)}</p>" if match.description else ""
        blocks.append(
            f'<div class="finding vuln {_e(match.severity.value)}">'
            f'<h4>{_badge(match.severity.value, match.severity.value)} '
            f"{_e(match.id)}: {_e(match.name)}</h4>"
            f"{description}{evidence}{fix}{references}"
            "</div>"
        )
    return f"<h3>{_e(t('rep.html.vulnerabilities_section'))}</h3>" + "".join(blocks)


def _compliance_block(entries: Sequence[ComplianceResult], t: Translator) -> str:
    if not entries:
        return ""
    parts = [f"<h3>{_e(t('rep.html.conformance_section'))}</h3>"]
    for outcome in entries:
        if outcome.status is ComplianceStatus.PASS:
            badge = _badge(t("rep.html.badge_pass"), "recommended")
        elif outcome.status is ComplianceStatus.NOT_ASSESSED:
            badge = _badge(t("rep.html.badge_not_assessed"), "weak")
        else:
            badge = _badge(t("rep.html.badge_fail"), "insecure")
        # The literal "compliance {id}: {status}" line keeps the machine-readable value
        # visible next to the coloured badge, as the text report shows it.
        name = _e(outcome.name) if outcome.name else _e(outcome.profile_id)
        if outcome.url:
            name = f'<a href="{_e(outcome.url)}" rel="noreferrer">{name}</a>'
        parts.append(
            f'<p class="compliance">{badge} <strong>{name}</strong> &mdash; '
            f"compliance {_e(outcome.profile_id)}: {_e(outcome.status.value)}</p>"
        )
        for violation in outcome.violations:
            parts.append(
                f'<p class="compliance note">&mdash; {_e(violation.subject)} '
                f"({_e(violation.reason)})</p>"
            )
    return "".join(parts)


# --------------------------------------------------------------------------- #
# Per-service and per-domain cards
# --------------------------------------------------------------------------- #


def _service_card(endpoint: EndpointResult, domain: str, t: Translator) -> str:
    grade = endpoint.grade or "-"
    verdict = endpoint.verdict
    tls = t("rep.html.implicit_tls") if endpoint.implicit_tls else t("rep.html.starttls")
    address = f"{endpoint.host}:{endpoint.port}"
    head = (
        '<div class="head">'
        f'<span class="grade {_grade_class(endpoint.grade)}">{_e(grade)}</span>'
        f'<span class="addr">{_e(address)}</span> '
        f'<span class="mono">{_e(endpoint.protocol)} &middot; {_e(tls)}</span>'
        '<span class="spacer"></span>'
        f"{_badge(verdict.value, _VERDICT_CLASSES[verdict])}"
        "</div>"
    )
    # The full set of measured facts, from the shared text builder, so the HTML never
    # hides anything the text report shows.
    facts_lines = [line.strip() for line in _endpoint_data_lines(endpoint, t)]
    facts = f'<pre class="facts">{_e(chr(10).join(facts_lines))}</pre>'
    ctx = _PoCContext(
        domain=domain, host=endpoint.host, port=endpoint.port, proto=endpoint.protocol,
        starttls=not endpoint.implicit_tls,
    )
    body = (
        facts
        + _findings_block(endpoint.findings, "rep.html.findings_section", t, ctx)
        + _vulnerabilities_block(endpoint.vulnerabilities, t)
        + _compliance_block(endpoint.compliance, t)
    )
    return f'<div class="service">{head}{body}</div>'


def _domain_card(result: MailTargetResult, t: Translator) -> str:
    anchor = _slug(result.target.raw)
    verdict = _domain_verdict(result)
    label = result.target.label or ""
    summary = (
        "<summary>"
        "<span>"
        f'<span class="name">{_e(result.target.raw)}</span><br>'
        f'<span class="sub">{_e(label)}</span>'
        "</span>"
        '<span class="spacer"></span>'
        f"{_badge(verdict.value, _VERDICT_CLASSES[verdict])}"
        "</summary>"
    )

    parts: List[str] = []
    if result.error:
        parts.append(f'<p class="error">{_e(result.error)}</p>')
    if result.mx_records:
        listed = ", ".join(
            f"{record.preference} {record.exchange or '(null MX)'}"
            for record in result.mx_records
        )
        parts.append(f"<p><strong>MX:</strong> {_e(listed)}</p>")
    if result.policies is not None:
        # _policy_lines always yields at least a DKIM line for a non-None policy set.
        items = "".join(
            f"<li>{_e(line.strip())}</li>" for line in _policy_lines(result.policies)
        )
        parts.append(
            f"<h3>{_e(t('rep.html.policies_heading'))}</h3><ul class=\"plain\">{items}</ul>"
        )
    # Domain-level findings (SPF/DKIM/DMARC/MTA-STS/TLS-RPT...) probe the DNS records;
    # the first published DKIM selector fills the DKIM dig, else a placeholder.
    selector = None
    if result.policies is not None:
        selector = next((key.selector for key in result.policies.dkim if key.selector), None)
    domain_ctx = _PoCContext(domain=result.target.host, selector=selector)
    parts.append(_findings_block(result.findings, "rep.html.domain_findings", t, domain_ctx))
    parts.append(_compliance_block(result.compliance, t))
    parts.extend(_service_card(endpoint, result.target.host, t) for endpoint in result.endpoints)
    body = f'<div class="body">{"".join(part for part in parts if part)}</div>'
    return f'<details class="target" id="{_e(anchor)}" open>{summary}{body}</details>'


def _legend(t: Translator) -> str:
    rows = [
        ('<span class="grade g-A">A</span>', "rep.html.legend_strong"),
        ('<span class="grade g-B">B</span>', "rep.html.legend_acceptable"),
        ('<span class="grade g-C">C</span>', "rep.html.legend_weak"),
        ('<span class="grade g-F">F</span>', "rep.html.legend_broken"),
    ]
    body = "".join(
        f'<tr><td>{cell}</td><td class="note">{_e(t(key))}</td></tr>' for cell, key in rows
    )
    return (
        f'<section class="card"><h2>{_e(t("rep.html.legend_heading"))}</h2>'
        '<div class="table-scroll"><table><tbody>' + body + "</tbody></table></div>"
        f'<p class="note">{_e(t("rep.html.scoring"))}</p></section>'
    )


def render(report: MailScanReport, t: Translator) -> str:
    """Render the report as a single self-contained HTML document."""
    from .. import PRODUCT_NAME, __version__

    cards = "".join(_domain_card(result, t) for result in report.results)
    controls = (
        f'<p class="note"><a href="#" data-action="expand">{_e(t("rep.html.expand_all"))}</a> '
        f'&middot; <a href="#" data-action="collapse">{_e(t("rep.html.collapse_all"))}</a></p>'
        if len(report.results) > 1
        else ""
    )
    header = (
        '<header class="page"><div class="wrap">'
        f"<h1>{_e(PRODUCT_NAME)} &mdash; {_e(t('rep.html.audit_title'))}</h1>"
        '<div class="meta">'
        f"<span>{_e(t('rep.html.targets_count', count=len(report.results)))}</span>"
        f"<span>{_e(PRODUCT_NAME)} {_e(__version__)}</span>"
        "</div></div></header>"
    )
    return (
        "<!DOCTYPE html>\n"
        f'<html lang="{_e(t.language)}"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>{_e(t('rep.html.doc_title', tool=PRODUCT_NAME))}</title>"
        f"<style>{_STYLE}</style></head><body>"
        + header
        + '<div class="wrap">'
        + _summary_section(report, t)
        + f'<section><h2>{_e(t("rep.html.details_heading"))}</h2>{controls}{cards}</section>'
        + _legend(t)
        + "<footer>"
        + f"{_e(t('rep.html.footer_generated_by', tool=PRODUCT_NAME, version=__version__))} "
        + _e(t("rep.html.footer_reflects"))
        + "</footer></div>"
        + f"<script>{_SCRIPT}</script>"
        + "</body></html>\n"
    )
