"""The human-readable report: what is wrong and what to do, target by target.

The same renderer serves ``console`` (to a terminal, optionally in colour) and ``text``
(to a file): a run summary that opens with what to fix first, the expiry calendar (what runs
out inside the window, nearest date first, already-expired at the head), the fleet remediation
plan (what single change closes the most, when the run has more than one endpoint to plan
across), then one block per target --
its MX records and DNS policies, the domain findings with their fix and the DNS records that
close them, and one block per service: the grade and what drives it, the findings and
vulnerabilities (worst first, each with its fix), the ready-to-paste configuration, the
conformance results and, last, the readable technical detail of everything measured.
Machine formats (json...) keep their own module; this one is for a person reading.
"""

from __future__ import annotations

import textwrap
from typing import List, Optional, Sequence, Tuple

from .. import sanitize
from ..assessment import target_verdict
from ..i18n import Translator
from ..models import (
    ComplianceResult,
    EndpointResult,
    Finding,
    MailScanReport,
    MailTargetResult,
    Recommendation,
    Severity,
    TlsFeatures,
    Verdict,
    VulnerabilityMatch,
)
from . import expiry
from .common import (
    anything_to_fix,
    config_software,
    endpoint_heading,
    fix_first,
    grade_driver,
    group_compliance,
    has_detail,
    is_fleet,
    most_frequent,
    mx_line,
    plan_caveat,
    plan_closes,
    plan_headline,
    plan_scopes,
    policy_lines,
    reanalysis_sources,
    remediation_plan,
    sentence_case,
    severity_label,
    strength_line,
    target_error_text,
    technical_detail,
    unchecked_notices,
    unjudged_groups,
    unjudged_intro,
    unjudged_line,
    verdict_label,
    wrap_comment,
)
from .options import RenderOptions

#: ANSI colours for a service's verdict and a finding's severity, when ``--color`` is on.
_VERDICT_COLOUR = {
    Verdict.SECURE: "32", Verdict.ACCEPTABLE: "32", Verdict.WEAK: "33",
    Verdict.INSECURE: "31", Verdict.UNKNOWN: "33", Verdict.ERROR: "31",
}
_SEVERITY_COLOUR = {
    Severity.CRITICAL: "31", Severity.HIGH: "31", Severity.MEDIUM: "33",
    Severity.LOW: "36", Severity.INFO: "36",
}
_DIM = "2"
_CYAN = "36"

#: The report is wrapped to this many columns (descriptions and comments).
_WIDTH = 100


class _Ansi:
    """Wraps text in an ANSI colour when enabled, and returns it untouched when not."""

    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled

    def paint(self, text: str, code: str) -> str:
        return f"\x1b[{code}m{text}\x1b[0m" if self.enabled else text


def _flag(value: object) -> str:
    """A tri-state feature value: ``yes`` / ``no`` / ``?`` for True / False / None."""
    return {True: "yes", False: "no", None: "?"}[value]  # type: ignore[index]


def _features_line(features: TlsFeatures) -> str:
    """Every handshake feature the tool determined, and its state, as one machine-shaped
    line (the CSV ``features`` cell)."""
    items = (
        ("secure-reneg", features.secure_renegotiation),
        ("EMS", features.extended_master_secret),
        ("EtM", features.encrypt_then_mac),
        ("fallback-SCSV", features.fallback_scsv),
        ("downgrade-sentinel", features.downgrade_sentinel),
        ("cipher-preference", features.enforces_cipher_preference),
        ("GREASE-tolerant", features.grease_tolerant),
        ("OCSP-staple", features.ocsp_stapling),
        ("0-RTT", features.early_data),
    )
    flags = ", ".join(f"{name}={_flag(value)}" for name, value in items)
    return f"{flags}, compression={features.compression.value}"


#: A report line and the ANSI colour code to paint it with (``None`` = leave uncoloured).
_Line = Tuple[str, Optional[str]]


def _wrapped(text: str, indent: int) -> List[str]:
    """``text`` wrapped to the console width, never inside a hyphenated name: a host such as
    ``weak-tls.example`` cut at its hyphen reads as two words."""
    prefix = " " * indent
    return [f"{prefix}{line}" for line in textwrap.wrap(text, width=_WIDTH - indent,
                                                       break_on_hyphens=False) or [""]]


def _finding_lines(
    findings: Sequence[Finding], t: Translator, indent: int, *, dim: bool,
) -> List[_Line]:
    """Each finding as ``[SEVERITY] title``, its description, its items, its fix and its
    references -- never a trailing separator when a part is missing."""
    lines: List[_Line] = []
    pad = " " * indent
    detail = _DIM if dim else None
    for finding in findings:
        lines.append((f"{pad}[{severity_label(t, finding.severity)}] {finding.title}",
                      _SEVERITY_COLOUR[finding.severity]))
        if finding.description:
            lines.extend((line, detail) for line in _wrapped(finding.description, indent + 2))
        lines.extend((f"{pad}  - {sentence_case(item)}", None) for item in finding.items)
        if finding.remediation:
            lines.extend((line, None) for line in
                         _wrapped(t("rep.con.fix", text=finding.remediation), indent + 2))
        if finding.references:
            lines.extend((line, detail) for line in
                         _wrapped(t("rep.con.see", refs=", ".join(finding.references)),
                                  indent + 2))
    return lines


def _vulnerability_lines(
    vulns: Sequence[VulnerabilityMatch], t: Translator, indent: int, *, dim: bool,
) -> List[_Line]:
    """Each vulnerability in the same shape as a finding: ``[SEVERITY] ID: name``, the
    description, the evidence, the fix and the references."""
    lines: List[_Line] = []
    pad = " " * indent
    detail = _DIM if dim else None
    for match in vulns:
        lines.append((f"{pad}[{severity_label(t, match.severity)}] {match.id}: {match.name}",
                      _SEVERITY_COLOUR[match.severity]))
        if match.description:
            lines.extend((line, detail) for line in _wrapped(match.description, indent + 2))
        lines.extend((f"{pad}  - {sentence_case(item)}", None) for item in match.evidence)
        if match.remediation:
            lines.extend((line, None) for line in
                         _wrapped(t("rep.con.fix", text=match.remediation), indent + 2))
        if match.references:
            lines.extend((line, detail) for line in
                         _wrapped(t("rep.con.see", refs=", ".join(match.references)),
                                  indent + 2))
    return lines


def _config_lines(
    recommendations: Sequence[Recommendation], title: str, intro: str, indent: int, *,
    dim: bool,
) -> List[_Line]:
    """A configuration (or DNS-records) block: the title, the intro, and each entry as its
    ``#`` comment lines followed by the line to paste (comment-only entries have no line)."""
    if not recommendations:
        return []
    pad = " " * indent
    detail = _DIM if dim else None
    lines: List[_Line] = [(f"{pad}{title}", None)]
    lines.extend((line, detail) for line in _wrapped(intro, indent + 2))
    for entry in recommendations:
        if entry.comment:
            lines.extend((f"{pad}  {line}", detail)
                         for line in wrap_comment(entry.comment, _WIDTH - indent - 4))
        config = entry.as_config_line()
        if config:
            lines.append((f"{pad}  {config}", _CYAN if dim else None))
    return lines


def _compliance_lines(
    outcomes: Sequence[ComplianceResult], t: Translator, indent: int,
) -> List[_Line]:
    """The conformance section: the failing profiles first, each with its violations (the
    rule text quoted, as it comes from the profile) and the requirements it could not check,
    then the passing ones on a single line, then each not-assessed one with the requirements
    it could not check. The status is said as it is everywhere, in lower case ("fail",
    "pass", "not assessed"). Nothing when no profile was evaluated here."""
    if not outcomes:
        return []
    groups = group_compliance(outcomes)
    pad = " " * indent
    lines: List[_Line] = [(f"{pad}{t('rep.sec.compliance')}:", None)]
    for outcome in groups.failing:
        head = t("rep.con.compliance_fail", name=outcome.name, id=outcome.profile_id)
        lines.append((f"{pad}  {head}", _SEVERITY_COLOUR[Severity.HIGH]))
        for violation in outcome.violations:
            quoted = t("rep.con.compliance_violation",
                       subject=sentence_case(violation.subject), reason=violation.reason)
            lines.append((f"{pad}    {quoted}", None))
        lines.extend(_unverified_lines(outcome, t, f"{pad}    "))
    if groups.passing:
        ids = ", ".join(f"{outcome.name} ({outcome.profile_id})" for outcome in groups.passing)
        lines.append((f"{pad}  {t('rep.con.compliance_pass', ids=ids)}", None))
    for outcome in groups.not_assessed:
        head = t("rep.con.compliance_not_assessed", name=outcome.name, id=outcome.profile_id)
        lines.append((f"{pad}  {head}", None))
        lines.extend(_unverified_lines(outcome, t, f"{pad}    "))
    return lines


def _unverified_lines(outcome: ComplianceResult, t: Translator, pad: str) -> List[_Line]:
    """Every requirement of a standard the scan could not verify, said as it is: a target's
    own detail, never cut (the caveats beside its violations, or why it is not assessed)."""
    return [(f"{pad}{t('rep.con.compliance_unverified', reason=reason)}", None)
            for reason in outcome.unverified]


def _endpoint_lines(
    endpoint: EndpointResult, t: Translator, options: RenderOptions, *, include_config: bool,
) -> List[_Line]:
    """One service: heading, what drives the grade, findings, vulnerabilities, suggested
    configuration, conformance, and the technical detail."""
    lines: List[_Line] = [
        (f"  {endpoint_heading(endpoint, t)}", _VERDICT_COLOUR[endpoint.verdict]),
    ]
    if options.summary_only:
        return lines
    driver = grade_driver(endpoint, t)
    if driver:
        lines.extend((line, None) for line in _wrapped(driver, 6))
    strength = strength_line(endpoint, t)
    if strength:
        lines.extend((line, None) for line in _wrapped(strength, 6))
    dim = options.color
    if endpoint.findings:
        lines.append((f"      {t('rep.sec.findings')}:", None))
        lines.extend(_finding_lines(endpoint.findings, t, 8, dim=dim))
    if endpoint.vulnerabilities:
        lines.append((f"      {t('rep.sec.vulnerabilities')}:", None))
        lines.extend(_vulnerability_lines(endpoint.vulnerabilities, t, 8, dim=dim))
    if include_config and endpoint.recommendations:
        software = config_software(endpoint)
        lines.extend(_config_lines(
            endpoint.recommendations,
            f"{t('rep.sec.recommendations', software=software)}:",
            t("rep.con.recommendations_intro", software=software), 6, dim=dim))
    lines.extend(_compliance_lines(endpoint.compliance, t, 6))
    if has_detail(endpoint):
        lines.append((f"      {t('rep.sec.technical_detail')}:", None))
        for depth, text in technical_detail(endpoint, t, notes=options.notes):
            lines.append((f"{'  ' * (4 + depth)}{text}", None))
    return lines


def _reanalysis_lines(report: MailScanReport, t: Translator, *, dim: bool) -> List[_Line]:
    """The banner that keeps a re-judged report from passing as a fresh audit, and the
    declaration of every judgement it could not remake.

    It opens the report, above the summary, because everything below it is a verdict on
    observations somebody else took on another day. Nothing at all for an ordinary scan.
    """
    provenance = report.reanalysed_from
    if provenance is None:
        return []
    detail = _DIM if dim else None
    lines: List[_Line] = [(t("rep.sec.reanalysis"), None)]
    lines.extend((line, detail) for line in _wrapped(t("rep.re.intro"), 2))
    sources, remaining = reanalysis_sources(report, t)
    lines.extend((f"  {line}", None) for line in sources)
    lines.extend(_more_lines(remaining, t, "  "))
    lines.append((f"  {t('rep.re.rejudged_at', at=provenance.reanalysed_at)}", None))
    lines.append(("", None))
    lines.append((f"{t('rep.sec.not_reevaluated')}:", None))
    lines.extend((line, detail) for line in _wrapped(unjudged_intro(report, t), 2))
    for group in unjudged_groups(report):
        lines.extend((line, None) for line in _wrapped(unjudged_line(group, t), 2))
    lines.append(("", None))
    return lines


def _summary_lines(report: MailScanReport, t: Translator) -> List[_Line]:
    """The run in numbers, what to fix first, and the most widespread findings."""
    summary = report.summary
    counts = summary.by_verdict
    need_action = sum(counts.get(verdict.value, 0) for verdict in (
        Verdict.WEAK, Verdict.INSECURE, Verdict.UNKNOWN, Verdict.ERROR))
    lines: List[_Line] = [(t("rep.sec.summary"), None)]
    rows = [
        (t("rep.txt.targets"), str(summary.targets_scanned)),
        (t("rep.txt.services"), f"{summary.reachable}/{summary.services_scanned}"),
        (t("rep.txt.secure"), str(counts.get(Verdict.SECURE.value, 0))),
        (t("rep.txt.acceptable"), str(counts.get(Verdict.ACCEPTABLE.value, 0))),
        (t("rep.txt.need_action"), str(need_action)),
        (t("rep.txt.unreachable"), str(summary.unreachable)),
        (t("rep.txt.vulnerable"), str(summary.vulnerable)),
    ]
    if summary.average_score is not None:
        rows.append((t("rep.txt.avg_score"), str(summary.average_score)))
    if summary.by_severity:
        by_severity = ", ".join(
            f"{severity_label(t, severity)} {summary.by_severity[severity.value]}"
            for severity in Severity if severity.value in summary.by_severity
        )
        rows.append((t("rep.txt.by_severity"), by_severity))
    lines.extend((f"  {label}: {value}", None) for label, value in rows)
    # «Fix first» and the most frequent findings only when there is something to fix: with
    # nothing scanned (or nothing found) they would only say so twice (rule 44).
    fix: List[_Line] = []
    fix.append((f"  {t('rep.sumhdr.fix_first')}:", None))
    priorities, remaining = fix_first(report)
    if priorities:
        for index, entry in enumerate(priorities, start=1):
            fix.append((
                f"    {index}. {entry.target} — [{severity_label(t, entry.severity)}] "
                f"{entry.title}",
                _SEVERITY_COLOUR[entry.severity],
            ))
        fix.extend(_more_lines(remaining, t))
    else:
        fix.append((f"    {t('rep.con.fix_first_none')}", None))
    fix.append((f"  {t('rep.sumhdr.most_frequent')}:", None))
    frequent, remaining = most_frequent(report, t)
    if frequent:
        for title, where in frequent:
            fix.append((f"    {title} ({where})", None))
        fix.extend(_more_lines(remaining, t))
    else:
        fix.append((f"    {t('rep.con.most_frequent_none')}", None))
    lines.extend(fix if anything_to_fix(report) else [])
    if not report.conformance_evaluated():
        # the one line that stands where the conformance sections would be
        lines.append((f"  {t('rep.con.conformance_not_evaluated')}", None))
    for notice in unchecked_notices(report, t):
        lines.extend((line, None) for line in _wrapped(notice, 2))
    lines.append(("", None))
    return lines


def _more_lines(remaining: int, t: Translator, indent: str = "    ") -> List[_Line]:
    """The "and N more" under a capped list (:func:`common.capped`), or nothing."""
    return [(f"{indent}{t('rep.val.and_more', n=remaining)}", None)] if remaining else []


def _expiry_lines(
    report: MailScanReport, t: Translator, options: RenderOptions, *, dim: bool,
) -> List[_Line]:
    """The expiry calendar: what runs out inside the window, nearest date first, with
    anything already past its date at the head and marked.

    It sits under the summary, where the run stops being a list of verdicts and starts being
    a diary. It is drawn **always** -- an empty window prints the line that says nothing
    expires in it, because a section that vanishes when it is clean leaves the reader unable
    to tell a clean estate from a check nobody ran, and that is the one that costs a weekend.
    """
    items = expiry.entries(report, options.expiry_window)
    detail = _DIM if dim else None
    lines: List[_Line] = [(f"{t('rep.sec.expiring')}:", None)]
    note = expiry.window_note(options.expiry_window, t, empty=not items)
    lines.extend((line, detail) for line in _wrapped(note, 2))
    for item in items:
        colour = _SEVERITY_COLOUR[Severity.HIGH] if item.expired else None
        # A hanging indent, so a wrapped entry cannot be mistaken for the next one.
        wrapped = textwrap.wrap(expiry.line(item, t), width=_WIDTH,
                                initial_indent="    ", subsequent_indent="      ")
        lines.extend((line, colour) for line in wrapped)
    lines.append(("", None))
    return lines


def _plan_lines(report: MailScanReport, t: Translator, *, dim: bool) -> List[_Line]:
    """The fleet remediation plan: every suggested change, numbered and worst first, each
    with what it closes, where it applies, the comment that says what stops being accepted
    and -- only when the places it applies to were given different comments -- whose comment
    is the one shown.

    Nothing at all when the run is a single service -- its own sections already say it --
    and nothing under ``--summary-only``, which promises a line per service and no more.
    """
    if not is_fleet(report):
        return []
    detail = _DIM if dim else None
    lines: List[_Line] = [(f"{t('rep.sec.remediation_plan')}:", None)]
    intro = f"{t('rep.plan.intro')} {t('rep.plan.intro_kinds')}"
    lines.extend((line, detail) for line in _wrapped(intro, 2))
    entries = remediation_plan(report)
    if not entries:
        lines.append((f"  {t('rep.plan.none')}", None))
        lines.append(("", None))
        return lines
    width = len(f"  {len(entries)}. ")  # every entry's detail lines hang under the widest number
    for index, entry in enumerate(entries, start=1):
        # A block of several lines is one change: its first line heads the entry and the
        # rest follow it, each on its own line, as they are pasted.
        first, *more = plan_headline(entry, index, t).split("\n")
        head = _wrapped(first, width)
        colour = _CYAN if dim else None
        # The number is part of the entry's text, so the renderer never spells the dot; it
        # only pads it, so that "1." and "10." start their change in the same column.
        number, _, rest = head[0].lstrip().partition(" ")
        lines.append(("  " + number.ljust(width - 2) + rest, colour))
        lines.extend((line, colour) for line in head[1:])
        lines.extend((" " * width + line, colour) for line in more)
        lines.append((" " * width + plan_closes(entry, t), _SEVERITY_COLOUR[entry.severity]))
        lines.extend((line, None) for line in _wrapped(plan_scopes(entry, t), width))
        if entry.comment:
            lines.extend((" " * width + line, detail)
                         for line in wrap_comment(entry.comment, _WIDTH - width - 2))
        caveat = plan_caveat(entry, t)
        if caveat:
            lines.extend((line, detail) for line in _wrapped(caveat, width))
    lines.append(("", None))
    return lines


def _target_lines(
    result: MailTargetResult, t: Translator, options: RenderOptions, *, include_config: bool,
) -> List[_Line]:
    """One domain: identity (MX), findings with their fix, the DNS records that close them,
    conformance, the policy detail, then its services."""
    verdict = verdict_label(t, target_verdict(result))
    lines: List[_Line] = [(f"# {result.target.raw}", None),
                          (f"  {t('rep.txt.target_verdict', verdict=verdict)}", None)]
    if result.error:
        lines.append((f"  ! {target_error_text(result.error, t)}", None))
    if result.mx_records:
        lines.append((f"  MX: {mx_line(result, t)}", None))
    if result.findings:
        lines.append((f"  {t('rep.sec.domain_findings')}:", None))
        if options.summary_only:
            lines.extend((f"    [{severity_label(t, finding.severity)}] {finding.title}",
                          _SEVERITY_COLOUR[finding.severity]) for finding in result.findings)
        else:
            lines.extend(_finding_lines(result.findings, t, 4, dim=options.color))
    if include_config and not options.summary_only:
        lines.extend(_config_lines(
            result.dns_records, f"{t('rep.sec.dns_records')}:",
            t("rep.con.dns_records_intro"), 2, dim=options.color))
    lines.extend(_compliance_lines(result.compliance, t, 2))
    if result.policies is not None and not options.summary_only:
        lines.append((f"  {t('rep.sec.technical_detail')}:", None))
        lines.extend((f"    {line}", None) for line in policy_lines(result.policies, t))
    for endpoint in result.endpoints:
        lines.extend(_endpoint_lines(endpoint, t, options, include_config=include_config))
    lines.append(("", None))
    return lines


def render(
    report: MailScanReport, translator: Translator,
    options: Optional[RenderOptions] = None, *, include_config: Optional[bool] = None,
) -> str:
    """The whole report as one human-readable string.

    ``options.color`` paints the verdicts and severities with ANSI codes; ``summary_only``
    collapses each service to its one-line grade and drops the DNS-policy detail; ``notes``
    adds the policy's per-algorithm explanations. ``include_config`` overrides
    ``options.include_config_snippet`` -- the ``text`` format forces it on, the ``console``
    one obeys the option.
    """
    options = options or RenderOptions()
    show_config = options.include_config_snippet if include_config is None else include_config
    ansi = _Ansi(options.color)
    lines: List[_Line] = _reanalysis_lines(report, translator, dim=options.color)
    lines += _summary_lines(report, translator)
    lines += _expiry_lines(report, translator, options, dim=options.color)
    if show_config and not options.summary_only:
        lines.extend(_plan_lines(report, translator, dim=options.color))
    for result in report.results:
        lines.extend(_target_lines(result, translator, options, include_config=show_config))
    # Each element is ONE line: neutralise the server-controlled control, C1, bidi and line-break
    # characters in it first (a banner cannot smuggle in an escape sequence, nor a DNS name a line
    # of its own), then paint our own colour on top -- so the neutralised text is what is coloured.
    rendered = [
        ansi.paint(sanitize.text(text), code) if code is not None else sanitize.text(text)
        for text, code in lines
    ]
    return "\n".join(rendered).rstrip() + "\n"
