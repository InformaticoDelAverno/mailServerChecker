"""A single self-contained HTML file: no external fonts, scripts or styles.

Nothing is fetched when the report is opened, so it leaks nothing to the network
and works offline. It adapts to the reader's light or dark theme, prints cleanly,
and follows a rich layout: a summary of the whole run
(stat cards, the most widespread vulnerabilities, conformance by profile, a table
of every domain), the expiry calendar, the fleet remediation plan, and then one
collapsible card per domain -- its MX records, DNS policies, domain findings and
conformance -- with a sub-card per service
carrying the measured crypto facts, findings, vulnerabilities and conformance.

The summary opens with what to fix first; every service card says what drives its grade,
lists its findings and vulnerabilities (worst first, each with its fix), offers the
ready-to-paste configuration, and ends with the readable technical detail -- built by
the same helpers the text report uses (:mod:`mail_server_checker.reporting.common`), so
the HTML and the text report never diverge and nothing measured is hidden here.
"""

from __future__ import annotations

import html as _html
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence

from ..assessment import target_verdict
from ..i18n import Translator
from ..models import (
    ComplianceResult,
    ComplianceStatus,
    EndpointResult,
    Finding,
    MailScanReport,
    MailTargetResult,
    Recommendation,
    Verdict,
    VulnerabilityMatch,
)
from . import expiry
from .common import (
    anything_to_fix,
    capped,
    config_software,
    fix_first,
    grade_driver,
    grade_label,
    group_compliance,
    has_detail,
    is_fleet,
    most_frequent,
    mx_line,
    plan_caveat,
    plan_change,
    plan_closes,
    plan_scopes,
    policy_lines,
    reanalysis_sources,
    remediation_plan,
    sentence_case,
    service_error_text,
    severity_label,
    strength_line,
    target_error_text,
    technical_detail,
    unchecked_notices,
    unjudged_groups,
    unjudged_intro,
    unjudged_line,
    upper_first,
    verdict_label,
    wrap_comment,
)
from .exploit import advice as _exploit_advice
from .options import RenderOptions

__all__ = ["render"]

#: A conformance section longer than this many rows is collapsed (a ``<details>``).
_CONFORMANCE_COLLAPSE_ROWS = 6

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
header.page .meta span { margin-right: 1.25rem; display: inline-block; max-width: 100%; }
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
  text-transform: uppercase;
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
}
pre.config {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: .8rem 1rem;
  overflow-x: auto;
  font-size: .82rem;
  margin: .6rem 0;
}
pre.config .comment { color: var(--muted); }
.driver { margin: .5rem 0 0; }
ul.detail { margin: .4rem 0; padding-left: 1.2rem; font-size: .9rem; }
ul.detail ul { margin: .1rem 0 .3rem; padding-left: 1.2rem; }
ol.priorities { margin: .4rem 0; padding-left: 1.4rem; }
ol.priorities li { margin: .2rem 0; }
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
.more { color: var(--muted); font-size: .85rem; margin: .3rem 0 0; }
.error { color: var(--insecure); font-weight: 600; }
ul.plain { margin: .4rem 0; padding-left: 1.2rem; }
footer {
  border-top: 1px solid var(--border);
  padding-top: 1rem;
  margin-top: 2rem;
  color: var(--muted);
  font-size: .82rem;
}
/* A condition of the scan the reader must not miss (the active probes not run). */
.notice {
  background: var(--surface);
  border: 1px solid var(--border);
  border-left: 4px solid var(--weak);
  border-radius: 8px;
  padding: .8rem 1rem;
  margin-bottom: 1.25rem;
  font-size: .9rem;
}
/* Responsive: the report never makes the page wider than the screen, on its
   own or inside the web page's iframe, from a 390 px phone to a desktop. Long
   unbroken strings (hashes, fingerprints, algorithm names, URLs, command
   lines) wrap anywhere; a wide table scrolls inside its own .table-scroll box,
   its words kept whole and its headings unwrapped so no column is shredded;
   on a phone a table.stack (algorithms, conformance detail) turns each row
   into a card instead; a <pre> keeps its lines and scrolls on its own, with
   its comments wrapped. */
html { -webkit-text-size-adjust: 100%; }
body { overflow-wrap: anywhere; }
table { overflow-wrap: break-word; }
th, .badge, .grade { overflow-wrap: normal; }
.table-scroll { max-width: 100%; }
pre { max-width: 100%; overflow-x: auto; white-space: pre; }
pre .comment { white-space: pre-wrap; }
img, svg { max-width: 100%; height: auto; }
@media (max-width: 640px) {
  body { font-size: 14px; padding: 0 .75rem 3rem; }
  h1 { font-size: 1.3rem; }
  h2 { font-size: 1.1rem; }
  header.page { padding: 1.25rem 0 1rem; margin-bottom: 1rem; }
  header.page .meta span { margin-right: .75rem; }
  .card, .target .body { padding: .9rem; }
  .target > summary { padding: .75rem .9rem; gap: .5rem .75rem; }
  .cards { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: .5rem; }
  .stat { padding: .7rem .8rem; }
  .stat .value { font-size: 1.4rem; }
  table { font-size: .85rem; }
  th, td { padding: .4rem .5rem; }
  .kv { grid-template-columns: minmax(0, 1fr); gap: 0; }
  .kv dt { margin-top: .4rem; }
  table.stack thead {
    position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0);
  }
  table.stack, table.stack tbody, table.stack tr { display: block; width: 100%; }
  table.stack tr { padding: .55rem 0; border-bottom: 1px solid var(--border); }
  table.stack tbody tr:last-child { border-bottom: none; }
  table.stack td { display: block; border: none; padding: .15rem 0; overflow-wrap: anywhere; }
  table.stack td:not(:last-child) { display: inline-block; margin-right: .6rem; }
}
@media print {
  body { background: #fff; padding: 0; font-size: 11pt; }
  .card, .stat, .target > summary, .target .body, .service {
    border-color: #bbb; break-inside: avoid;
  }
  .target > summary { background: #fff; }
  details { display: block; }
  details > summary { list-style: none; }
  pre { white-space: pre-wrap; overflow: visible; }
  .table-scroll { overflow: visible; }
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


def _more(remaining: int, t: Translator) -> str:
    """The "and N more" of a capped list or table (:func:`common.capped`): one form
    everywhere, a line of its own after the list -- never one more bullet or row."""
    return f'<p class="more">{_e(t("rep.val.and_more", n=remaining))}</p>' if remaining else ""


def _conf_group(t: Translator, label_key: str, names: List[str], css_class: str) -> str:
    if not names:
        return ""
    shown, remaining = capped(names)
    items = "".join(f"<li>{_e(name)}</li>" for name in shown)
    return (
        f'<div class="conf-group"><h4>{_e(t(label_key))} '
        f'{_badge(str(len(names)), css_class)}</h4><ul>{items}</ul>{_more(remaining, t)}</div>'
    )


def _domain_verdict(result: MailTargetResult) -> Verdict:
    """The domain's verdict, computed by the engine (:func:`assessment.target_verdict`): its
    services' and its own findings'. Recomputed here so a report assembled by hand reads
    the same as a scanned one."""
    return target_verdict(result)


# --------------------------------------------------------------------------- #
# Whole-run summary
# --------------------------------------------------------------------------- #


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


def _not_evaluated_key(options: RenderOptions) -> str:
    """The "no standard was evaluated" notice for whoever reads the report.

    The command line's names the flag to pass; the web's points at the form, because a
    reader of the web front end has no ``--profile`` to type.
    """
    if options.surface == "web":
        return "rep.html.conformance_not_evaluated_web"
    return "rep.html.conformance_not_evaluated"


def _conformance_by_profile(
    report: MailScanReport, t: Translator,
    notice_key: str = "rep.html.conformance_not_evaluated",
) -> str:
    """The run's conformance card -- or, when no profile was evaluated, the one-line note
    saying so and how to ask for it (``notice_key``: on the command line or in the web)."""
    profiles = _aggregate_profiles(report)
    if not report.conformance_evaluated():
        return (
            f'<div class="card"><h2>{_e(t("rep.html.conformance_heading"))}</h2>'
            f'<p class="note">{_e(t(notice_key))}</p></div>'
        )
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
            failed, remaining = capped(agg.failed)
            items = "".join(
                f"<li>{_e(server)}"
                + (
                    ': <span class="mono">' + _e(", ".join(agg.offenders[server])) + "</span>"
                    if agg.offenders.get(server)
                    else ""
                )
                + "</li>"
                for server in failed
            )
            fail_group = (
                '<div class="conf-group"><h4>'
                f'{_e(t("rep.html.badge_fail"))} '
                f'{_badge(str(len(agg.failed)), "insecure")}'
                f"</h4><ul>{items}</ul>{_more(remaining, t)}</div>"
            )
        groups = (
            _conf_group(t, "rep.html.badge_pass", agg.passed, "recommended")
            + fail_group
            + _conf_group(t, "rep.html.badge_not_assessed", agg.not_assessed, "weak")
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


def _fix_first_card(report: MailScanReport, t: Translator) -> str:
    """The worst findings across the run, worst first: what to fix first."""
    priorities, remaining = fix_first(report)
    if not priorities:
        body = f'<p class="note">{_e(t("rep.con.fix_first_none"))}</p>'
    else:
        items = "".join(
            f"<li>{_badge(severity_label(t, entry.severity), entry.severity.value)} "
            f"<strong>{_e(entry.target)}</strong> &mdash; {_e(entry.title)}</li>"
            for entry in priorities
        )
        body = f'<ol class="priorities">{items}</ol>' + _more(remaining, t)
    return f'<div class="card"><h2>{_e(t("rep.sumhdr.fix_first"))}</h2>{body}</div>'


def _most_frequent_card(report: MailScanReport, t: Translator) -> str:
    frequent, remaining = most_frequent(report, t)
    if not frequent:
        return ""
    rows = "".join(
        f"<tr><td>{_e(title)}</td><td>{_e(where)}</td></tr>"
        for title, where in frequent
    )
    return (
        f'<div class="card"><h2>{_e(t("rep.sumhdr.most_frequent"))}</h2>'
        '<div class="table-scroll"><table>'
        f"<thead><tr><th>{_e(t('rep.html.col_finding'))}</th>"
        f"<th>{_e(t('rep.html.col_services'))}</th></tr></thead>"
        f"<tbody>{rows}</tbody></table></div>{_more(remaining, t)}</div>"
    )


def _active_probes_notice(report: MailScanReport, t: Translator, web: bool) -> str:
    """What the run did not check (:func:`common.unchecked_notices`), said instead of left
    out: the active probes not run, trust not evaluated, services scanned in part. A report
    that stayed silent would pass any of them off as clean."""
    return "".join(f'<div class="notice" role="note">{_e(notice)}</div>'
                   for notice in unchecked_notices(report, t, web=web))


def _summary_section(
    report: MailScanReport, t: Translator,
    notice_key: str = "rep.html.conformance_not_evaluated",
) -> str:
    summary = report.summary
    counts = summary.by_verdict
    # Every non-secure, non-acceptable verdict needs attention, INCLUDING unjudgeable and
    # errored ones -- otherwise a service whose verdict is neither SECURE nor ACCEPTABLE
    # would vanish from both cards and the counts would not add up to the services scanned.
    need_action = sum(counts.get(verdict.value, 0) for verdict in (
        Verdict.WEAK, Verdict.INSECURE, Verdict.UNKNOWN, Verdict.ERROR))
    cards = [
        _stat(t, summary.targets_scanned, "rep.html.stat_domains"),
        _stat(t, f"{summary.reachable}/{summary.services_scanned}", "rep.html.stat_reachable"),
        _stat(t, counts.get(Verdict.SECURE.value, 0), "rep.html.stat_secure", "ok"),
        _stat(t, counts.get(Verdict.ACCEPTABLE.value, 0), "rep.html.stat_acceptable",
              "acceptable"),
        _stat(t, need_action, "rep.html.stat_need_action", "insecure"),
        _stat(t, summary.unreachable, "rep.html.stat_unreachable", "unknown"),
        _stat(t, summary.vulnerable, "rep.html.stat_vulnerable", "insecure"),
        _stat(
            t,
            summary.average_score if summary.average_score is not None else "-",
            "rep.html.stat_avg_score",
        ),
    ]

    widespread = ""
    if summary.by_vulnerability:
        widest, remaining = capped(list(summary.by_vulnerability.items()))
        rows = "".join(
            f'<tr><td class="mono">{_e(identifier)}</td>'
            f"<td>{_e(t('rep.html.count_of', count=count, total=summary.services_scanned))}"
            "</td></tr>"
            for identifier, count in widest
        )
        widespread = (
            f'<div class="card"><h2>{_e(t("rep.html.widespread_heading"))}</h2>'
            '<div class="table-scroll"><table>'
            f"<thead><tr><th>{_e(t('rep.html.col_identifier'))}</th>"
            f"<th>{_e(t('rep.html.col_services'))}</th></tr></thead>"
            f"<tbody>{rows}</tbody></table></div>{_more(remaining, t)}</div>"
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
            f"<td>{_badge(verdict_label(t, verdict), _VERDICT_CLASSES[verdict])}</td>"
            f"<td>{_e(findings)}</td>"
            "</tr>"
        )

    return (
        '<section id="summary">'
        f'<div class="cards">{"".join(cards)}</div>'
        f"{_fix_first_card(report, t) if anything_to_fix(report) else ''}"
        f"{_most_frequent_card(report, t)}"
        f"{widespread}"
        f"{_conformance_by_profile(report, t, notice_key)}"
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
    for finding in findings:  # already worst-first: the scanner sorted them once
        severity = finding.severity.value
        items = ""
        if finding.items:
            items = "<ul>" + "".join(f"<li>{_e(sentence_case(item))}</li>"
                                     for item in finding.items) + "</ul>"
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
            f'{_badge(severity_label(t, finding.severity), severity)}'
            f'<span class="title">{_e(finding.title)}</span>'
            f"{description}{items}{fix}{references}{poc}</div>"
        )
    return f"<h3>{_e(t(heading_key))}</h3>" + "".join(blocks)


def _vulnerabilities_block(vulns: Sequence[VulnerabilityMatch], t: Translator) -> str:
    if not vulns:
        return ""
    blocks = []
    for match in vulns:  # already worst-first: the scanner sorted them once
        evidence = ""
        if match.evidence:
            evidence = "<ul>" + "".join(f"<li>{_e(sentence_case(item))}</li>"
                                        for item in match.evidence) + "</ul>"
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
            f'<h4>{_badge(severity_label(t, match.severity), match.severity.value)} '
            f"{_e(match.id)}: {_e(match.name)}</h4>"
            f"{description}{evidence}{fix}{references}"
            "</div>"
        )
    return f"<h3>{_e(t('rep.html.vulnerabilities_section'))}</h3>" + "".join(blocks)


def _profile_name(outcome: ComplianceResult) -> str:
    name = _e(outcome.name) if outcome.name else _e(outcome.profile_id)
    if outcome.url:
        # A new tab: inside the web front end's sandboxed frame a link would not navigate.
        name = f'<a href="{_e(outcome.url)}" rel="noreferrer" target="_blank">{name}</a>'
    return f'<strong>{name}</strong> <span class="mono">{_e(outcome.profile_id)}</span>'


def _unverified_html(outcome: ComplianceResult, t: Translator) -> str:
    """Every requirement of a standard the scan could not verify: the target's own detail,
    never cut."""
    lines = [t("rep.con.compliance_unverified", reason=reason) for reason in outcome.unverified]
    return "".join(f'<p class="compliance note">{_e(line)}</p>' for line in lines)


def _compliance_block(entries: Sequence[ComplianceResult], t: Translator) -> str:
    """The conformance section: failing profiles first, each with its violations (the rule
    text quoted, as it comes from the profile) and the requirements it could not check, then
    the passing ones on one line, then each not-assessed one with the requirements it could
    not check; collapsed when it has many rows."""
    if not entries:
        return ""
    groups = group_compliance(entries)
    parts: List[str] = []
    for outcome in groups.failing:
        parts.append(
            f'<p class="compliance">{_badge(t("rep.html.badge_fail"), "insecure")} '
            f"{_profile_name(outcome)}</p>"
        )
        for violation in outcome.violations:
            parts.append(
                f'<p class="compliance note">&mdash; {_e(sentence_case(violation.subject))}: '
                f'<q class="cita">{_e(violation.reason)}</q></p>'
            )
        parts.append(_unverified_html(outcome, t))
    if groups.passing:
        names = ", ".join(_profile_name(outcome) for outcome in groups.passing)
        parts.append(
            f'<p class="compliance">{_badge(t("rep.html.badge_pass"), "recommended")} {names}</p>'
        )
    for outcome in groups.not_assessed:
        parts.append(
            f'<p class="compliance">{_badge(t("rep.html.badge_not_assessed"), "weak")} '
            f"{_profile_name(outcome)}</p>"
        )
        parts.append(_unverified_html(outcome, t))
    heading = _e(t("rep.html.conformance_section"))
    body = "".join(parts)
    if groups.rows <= _CONFORMANCE_COLLAPSE_ROWS:
        return f"<h3>{heading}</h3>{body}"
    counts = t("rep.html.conformance_rows", failed=len(groups.failing),
               passed=len(groups.passing), not_assessed=len(groups.not_assessed))
    return (
        f'<details class="profile conformance"><summary><h3>{heading}</h3> '
        f'<span class="note">{_e(counts)}</span></summary>'
        f'<div class="conf-groups">{body}</div></details>'
    )


# --------------------------------------------------------------------------- #
# Per-service and per-domain cards
# --------------------------------------------------------------------------- #


def _config_block(
    recommendations: Sequence[Recommendation], title: str, intro: str,
) -> str:
    """A ready-to-paste block: each entry's comment as ``#`` lines, then the line itself."""
    if not recommendations:
        return ""
    lines: List[str] = []
    for entry in recommendations:
        if entry.comment:
            lines.extend(f'<span class="comment">{_e(line)}</span>'
                         for line in wrap_comment(entry.comment))
        config = entry.as_config_line()
        if config:
            lines.append(_e(config))
    return (
        f"<h3>{_e(title)}</h3><p class=\"note\">{_e(intro)}</p>"
        f'<pre class="config">{chr(10).join(lines)}</pre>'
    )


def _detail_block(endpoint: EndpointResult, t: Translator, options: RenderOptions) -> str:
    """The readable technical detail: a labelled list, one nested level for sub-facts."""
    if not has_detail(endpoint):
        return ""
    groups: List[tuple] = []  # (fact, [sub-facts]) -- the detail nests one level at most
    for depth, text in technical_detail(endpoint, t, notes=options.notes):
        if depth == 0 or not groups:
            groups.append((text, []))
        else:
            groups[-1][1].append(text)
    items = []
    for text, subs in groups:
        nested = "<ul>" + "".join(f"<li>{_e(sub)}</li>" for sub in subs) + "</ul>" if subs else ""
        items.append(f"<li>{_e(text)}{nested}</li>")
    return (
        f"<h3>{_e(t('rep.sec.technical_detail'))}</h3>"
        f'<ul class="detail">{"".join(items)}</ul>'
    )


def _service_card(
    endpoint: EndpointResult, domain: str, t: Translator, options: RenderOptions,
) -> str:
    grade = grade_label(endpoint, t) or "-"
    verdict = endpoint.verdict
    tls = t("rep.html.implicit_tls") if endpoint.implicit_tls else t("rep.html.starttls")
    address = f"{endpoint.host}:{endpoint.port}"
    head = (
        '<div class="head">'
        f'<span class="grade {_grade_class(endpoint.grade)}">{_e(grade)}</span>'
        f'<span class="addr">{_e(address)}</span> '
        f'<span class="mono">{_e(endpoint.protocol)} &middot; {_e(tls)}</span>'
        '<span class="spacer"></span>'
        f"{_badge(verdict_label(t, verdict), _VERDICT_CLASSES[verdict])}"
        "</div>"
    )
    state = ""
    if not endpoint.reachable:
        detail = f" ({service_error_text(endpoint, t)})"
        state = f'<p class="error">{_e(upper_first(t("cli.report.unreachable")))}{_e(detail)}</p>'
    elif endpoint.implicit_tls is False and endpoint.starttls_advertised is False:
        state = f'<p class="error">{_e(upper_first(t("cli.report.cleartext")))}</p>'
    driver = grade_driver(endpoint, t)
    driver_html = f'<p class="driver">{_e(driver)}</p>' if driver else ""
    strength = strength_line(endpoint, t)
    limited_html = f'<p class="note">{_e(strength)}</p>' if strength else ""
    ctx = _PoCContext(
        domain=domain, host=endpoint.host, port=endpoint.port, proto=endpoint.protocol,
        starttls=not endpoint.implicit_tls,
    )
    config = ""
    if options.include_config_snippet:
        software = config_software(endpoint)
        config = _config_block(
            endpoint.recommendations, t("rep.sec.recommendations", software=software),
            t("rep.html.config_intro", software=software))
    body = (
        state + driver_html + limited_html
        + _findings_block(endpoint.findings, "rep.html.findings_section", t, ctx)
        + _vulnerabilities_block(endpoint.vulnerabilities, t)
        + config
        + _compliance_block(endpoint.compliance, t)
        + _detail_block(endpoint, t, options)
    )
    return f'<div class="service">{head}{body}</div>'


def _domain_card(result: MailTargetResult, t: Translator, options: RenderOptions) -> str:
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
        f"{_badge(verdict_label(t, verdict), _VERDICT_CLASSES[verdict])}"
        "</summary>"
    )

    parts: List[str] = []
    if result.error:
        error = sentence_case(target_error_text(result.error, t))
        parts.append(f'<p class="error">{_e(error)}</p>')
    if result.mx_records:
        parts.append(f"<p><strong>MX:</strong> {_e(mx_line(result, t))}</p>")
    # Domain-level findings (SPF/DKIM/DMARC/MTA-STS/TLS-RPT...) probe the DNS records;
    # the first published DKIM selector fills the DKIM dig, else a placeholder.
    selector = None
    if result.policies is not None:
        selector = next((key.selector for key in result.policies.dkim if key.selector), None)
    domain_ctx = _PoCContext(domain=result.target.host, selector=selector)
    parts.append(_findings_block(result.findings, "rep.html.domain_findings", t, domain_ctx))
    if options.include_config_snippet:
        parts.append(_config_block(
            result.dns_records, t("rep.sec.dns_records"), t("rep.html.dns_intro")))
    parts.append(_compliance_block(result.compliance, t))
    if result.policies is not None:
        # the domain's technical detail: policy_lines always yields at least a DKIM line
        items = "".join(
            f"<li>{_e(line)}</li>" for line in policy_lines(result.policies, t)
        )
        parts.append(
            f"<h3>{_e(t('rep.sec.technical_detail'))} &middot; "
            f"{_e(t('rep.html.policies_heading'))}</h3><ul class=\"plain\">{items}</ul>"
        )
    parts.extend(_service_card(endpoint, result.target.host, t, options)
                 for endpoint in result.endpoints)
    body = f'<div class="body">{"".join(part for part in parts if part)}</div>'
    return f'<details class="target" id="{_e(anchor)}" open>{summary}{body}</details>'


def _expiry_section(report: MailScanReport, t: Translator, options: RenderOptions) -> str:
    """The expiry calendar as one card between the summary and the plan: the window, then
    every entry in date order, what has already lapsed at the head and in bold.

    Always on the page. The empty case prints the sentence that says nothing expires inside
    the window -- the proof the look was taken, which an absent section does not give.
    """
    items = expiry.entries(report, options.expiry_window)
    window = expiry.window_note(options.expiry_window, t, empty=not items)
    note = f'<p class="note">{_e(window)}</p>'
    body = ""
    if items:
        rows = []
        for item in items:
            text = _e(expiry.line(item, t))
            rows.append(f"<li><strong>{text}</strong></li>" if item.expired else f"<li>{text}</li>")
        body = f'<ol class="priorities">{"".join(rows)}</ol>'
    return (
        '<section id="expiry"><div class="card">'
        f'<h2>{_e(t("rep.sec.expiring"))}</h2>{note}{body}</div></section>'
    )


def _remediation_plan_section(
    report: MailScanReport, t: Translator, options: RenderOptions,
) -> str:
    """The fleet remediation plan, between the summary and the per-domain detail: one card,
    the changes worst first, each labelled with what it is (a directive, a record, an action),
    what it closes, where it applies, its comment as the ``#`` lines it would be pasted with,
    and -- only when the places it applies to were given different comments -- whose comment
    that is. Absent for a single service, off with the rest of the suggestions, and out of
    the way under ``--summary-only``."""
    if options.summary_only or not options.include_config_snippet or not is_fleet(report):
        return ""
    entries = remediation_plan(report)
    if not entries:
        body = f'<p class="note">{_e(t("rep.plan.none"))}</p>'
    else:
        items = []
        for entry in entries:
            comment = ""
            if entry.comment:
                comment = '<pre class="config">' + "\n".join(
                    f'<span class="comment">{_e(line)}</span>'
                    for line in wrap_comment(entry.comment)) + "</pre>"
            caveat = plan_caveat(entry, t)
            if caveat:
                caveat = f'<p class="note">{_e(caveat)}</p>'
            # The numbers come from the ordered list, so the entry's own text carries none. A
            # block of several lines is one change, each line on its own.
            change = "<br>".join(_e(part) for part in plan_change(entry, t).split("\n"))
            items.append(
                f'<li><span class="mono">{change}</span>'
                f'<p class="note">{_badge(severity_label(t, entry.severity), entry.severity.value)}'
                f' {_e(plan_closes(entry, t))}</p>'
                f'<p class="note">{_e(plan_scopes(entry, t))}</p>{comment}{caveat}</li>'
            )
        body = f'<ol class="priorities">{"".join(items)}</ol>'
    intro = f'{t("rep.plan.intro")} {t("rep.plan.intro_kinds")}'
    return (
        '<section id="remediation-plan"><div class="card">'
        f'<h2>{_e(t("rep.sec.remediation_plan"))}</h2>'
        f'<p class="note">{_e(intro)}</p>{body}</div></section>'
    )


def _reanalysis_section(report: MailScanReport, t: Translator) -> str:
    """The banner of a re-judged report, and every judgement it could not remake.

    First thing on the page, above the summary, so the reader learns what they are looking
    at before they read a single grade: which stored reports it came from, **when those
    observations were taken**, when they were re-judged, and what has no answer here at all.
    Empty for an ordinary scan.
    """
    provenance = report.reanalysed_from
    if provenance is None:
        return ""
    lines, remaining = reanalysis_sources(report, t)
    sources = "".join(f'<li class="mono">{_e(line)}</li>' for line in lines)
    unjudged = "".join(
        f"<li>{_e(unjudged_line(group, t))}</li>" for group in unjudged_groups(report))
    return (
        '<section id="reanalysis"><div class="card">'
        f'<h2>{_e(t("rep.sec.reanalysis"))}</h2>'
        f'<p class="note">{_e(t("rep.re.intro"))}</p>'
        f"<ul>{sources}</ul>{_more(remaining, t)}"
        f'<p class="note">{_e(t("rep.re.rejudged_at", at=provenance.reanalysed_at))}</p>'
        f'<h3>{_e(t("rep.sec.not_reevaluated"))}</h3>'
        f'<p class="note">{_e(unjudged_intro(report, t))}</p>'
        f"<ul>{unjudged}</ul></div></section>"
    )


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


def render(
    report: MailScanReport, t: Translator, options: Optional[RenderOptions] = None,
) -> str:
    """Render the report as a single self-contained HTML document.

    ``options.include_config_snippet`` gates the suggested configuration and DNS records;
    ``options.notes`` adds the per-algorithm explanations to the technical detail.
    """
    from .. import PRODUCT_NAME, __version__

    options = options or RenderOptions()
    domains = len(report.results)
    # One domain and several are two strings, not one with a parenthesised plural.
    counted = "rep.html.targets_count_one" if domains == 1 else "rep.html.targets_count_many"
    cards = "".join(_domain_card(result, t, options) for result in report.results)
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
        f"<span>{_e(t(counted, count=domains))}</span>"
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
        + _reanalysis_section(report, t)
        + _active_probes_notice(report, t, options.surface == "web")
        + _summary_section(report, t, _not_evaluated_key(options))
        + _expiry_section(report, t, options)
        + _remediation_plan_section(report, t, options)
        + f'<section><h2>{_e(t("rep.html.details_heading"))}</h2>{controls}{cards}</section>'
        + _legend(t)
        + "<footer>"
        + f"{_e(t('rep.html.footer_generated_by', tool=PRODUCT_NAME, version=__version__))} "
        + _e(t("rep.html.footer_reflects"))
        + "</footer></div>"
        + f"<script>{_SCRIPT}</script>"
        + "</body></html>\n"
    )
