"""Command line interface for mailServerChecker.

Parses the target specifications, runs the scan and renders the report in the
chosen format(s). The parser stays on the family's shared option spine so later
phases extend ``build_parser`` rather than reshape it.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import List, Optional

from . import PRODUCT_NAME, __version__, history, reporting, wizard
from .compare import CompareError, compare, load_baseline
from .compliance import load_profile_editions, load_profiles
from .i18n import Translator, resolve_language
from .messages import MESSAGES
from .models import ComplianceStatus, MailScanReport, Severity, Verdict
from .plugins import load_plugins
from .policy import Policy, PolicyError, default_policy_path
from .scanner import scan
from .starttls import DEFAULT_TIMEOUT
from .targets import TargetError, build_targets, parse_ports


def _prescan_language(argv: List[str]) -> Optional[str]:
    """Read ``--lang`` off raw argv before argparse builds its translated help."""
    for index, token in enumerate(argv):
        if token == "--lang":
            return argv[index + 1] if index + 1 < len(argv) else None
        if token.startswith("--lang="):
            return token.split("=", 1)[1]
    return None


def build_parser(t: Translator) -> argparse.ArgumentParser:
    """Build the argument parser with its help text in the chosen language."""
    parser = argparse.ArgumentParser(
        prog="mail-server-checker",
        description=t("cli.description"),
    )
    parser.add_argument("targets", nargs="*", help=t("cli.help.targets"))
    parser.add_argument("-w", "--wizard", action="store_true", help=t("cli.help.wizard"))
    parser.add_argument("--lang", metavar="LANG", help=t("cli.help.lang"))
    parser.add_argument("-f", "--file", action="append", default=[], help=t("cli.help.file"))
    parser.add_argument("-p", "--port", help=t("cli.help.port"))
    parser.add_argument(
        "-t", "--timeout", type=float, default=DEFAULT_TIMEOUT, help=t("cli.help.timeout")
    )
    parser.add_argument("--active", action="store_true", help=t("cli.help.active"))
    parser.add_argument("--sni", metavar="NAME", help=t("cli.help.sni"))
    parser.add_argument(
        "--concurrency", type=int, default=1, metavar="N", help=t("cli.help.concurrency")
    )
    parser.add_argument("--format", default="console", help=t("cli.help.format"))
    parser.add_argument("-o", "--output", help=t("cli.help.output"))
    parser.add_argument("--compare", metavar="BASELINE", help=t("cli.help.compare"))
    parser.add_argument("--history", metavar="FILE", help=t("cli.help.history"))
    parser.add_argument(
        "--fail-on-regression", action="store_true", help=t("cli.help.fail_on_regression")
    )
    parser.add_argument(
        "--fail-on-insecure", action="store_true", help=t("cli.help.fail_on_insecure")
    )
    parser.add_argument(
        "--fail-on", choices=["never", "critical", "high", "medium", "low", "info"],
        default="never", help=t("cli.help.fail_on"),
    )
    parser.add_argument(
        "--require-profile", action="append", default=[], metavar="ID",
        help=t("cli.help.require_profile"),
    )
    parser.add_argument("-q", "--quiet", action="store_true", help=t("cli.help.quiet"))
    parser.add_argument("-v", "--verbose", action="store_true", help=t("cli.help.verbose"))
    colour = parser.add_mutually_exclusive_group()
    colour.add_argument("--color", action="store_true", help=t("cli.help.color"))
    colour.add_argument("--no-color", action="store_true", help=t("cli.help.no_color"))
    parser.add_argument(
        "--summary-only", action="store_true", help=t("cli.help.summary_only")
    )
    parser.add_argument("--notes", action="store_true", help=t("cli.help.notes"))
    parser.add_argument(
        "--history-report", action="store_true", help=t("cli.help.history_report")
    )
    parser.add_argument(
        "--export-policy", metavar="FILE", help=t("cli.help.export_policy")
    )
    parser.add_argument(
        "--retries", type=int, default=1, metavar="N", help=t("cli.help.retries")
    )
    parser.add_argument(
        "--dns-server", action="append", default=[], metavar="HOST",
        help=t("cli.help.dns_server"),
    )
    parser.add_argument("--config", metavar="FILE", help=t("cli.help.config"))
    parser.add_argument("--show-policy", action="store_true", help=t("cli.help.show_policy"))
    parser.add_argument("--ca-bundle", metavar="FILE", help=t("cli.help.ca_bundle"))
    parser.add_argument("--no-trust", action="store_true", help=t("cli.help.no_trust"))
    parser.add_argument(
        "--profile", action="append", default=[], metavar="ID", help=t("cli.help.profile")
    )
    parser.add_argument(
        "--list-profiles", action="store_true", help=t("cli.help.list_profiles")
    )
    parser.add_argument(
        "--list-vulnerabilities", action="store_true",
        help=t("cli.help.list_vulnerabilities"),
    )
    parser.add_argument(
        "--list-plugins", action="store_true", help=t("cli.help.list_plugins")
    )
    parser.add_argument(
        "--plugin-dir", action="append", default=[], metavar="DIR", help=t("cli.help.plugin_dir")
    )
    parser.add_argument("--version", action="store_true", help=t("cli.help.version"))
    return parser


def _emit(
    report: MailScanReport, formats: List[str], output: Optional[str], t: Translator,
    *, color: bool, summary_only: bool, notes: bool,
) -> None:
    """Render the report in every requested format, to a file or standard output.

    ``color``/``summary_only``/``notes`` shape the human-readable text report; the machine
    formats ignore them. Colour is only ever applied to the terminal (``console``/``text``)
    and never when the report is written to a file, where escape codes would corrupt it.
    """
    rendered = {}
    for fmt in formats:
        use_color = color and fmt in ("console", "text") and not output
        rendered[fmt] = reporting.render(
            report, fmt, t, color=use_color, summary_only=summary_only, notes=notes
        )
    if output:
        base = Path(output)
        for fmt, content in rendered.items():
            path = base if len(formats) == 1 else base.with_suffix("." + reporting.extension(fmt))
            path.write_text(content if content.endswith("\n") else content + "\n", encoding="utf-8")
    else:
        sys.stdout.write("\n".join(rendered.values()))


def main(argv: Optional[List[str]] = None) -> int:
    """Entry point: resolve the language, parse arguments, scan, render."""
    raw = list(sys.argv[1:] if argv is None else argv)
    language = resolve_language(_prescan_language(raw))
    t = Translator(language, MESSAGES)
    parser = build_parser(t)
    args = parser.parse_args(raw)

    if args.version:
        print(f"{PRODUCT_NAME} {__version__}")
        return 0
    if args.wizard:
        if not sys.stdin.isatty():
            print(t("cli.wizard_needs_tty"), file=sys.stderr)
            return 2
        profiles = load_profiles()
        profile_labels = {
            pid: f"{p.name} ({p.authority})" + (f", {p.edition}" if p.edition else "")
            for pid, p in profiles.items()
        }
        built = wizard.run_wizard(
            sorted(profiles),
            reporting.FORMATS,
            ask=input,
            emit=print,
            t=t,
            profile_labels=profile_labels,
        )
        return main(built) if built is not None else 0
    if args.list_profiles:
        profiles = load_profiles()
        if not profiles:
            print(t("cli.no_profiles"))
        for profile_id in sorted(profiles):
            profile = profiles[profile_id]
            edition = f"  [{profile.edition_id}]" if profile.edition_id else ""
            print(f"{profile_id}  {profile.name}{edition}")
        return 0

    config = Path(args.config) if args.config else None
    if args.export_policy:
        return _export_policy(Path(args.export_policy), config, t)
    if args.show_policy or args.list_vulnerabilities:
        try:
            policy = Policy.load(path=config, language=language)
        except PolicyError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        if args.show_policy:
            for line in policy.describe():
                print(line)
        else:
            _print_vulnerabilities(policy)
        return 0

    plugins, plugin_problems = load_plugins(
        [Path(directory) for directory in args.plugin_dir] or None
    )
    for problem in plugin_problems:
        print(problem, file=sys.stderr)
    if args.list_plugins:
        if not plugins:
            print(t("cli.no_plugins"))
        for plugin in plugins:
            print(f"{plugin.id}  [{plugin.kind}]  {plugin.name}")
        return 0

    selected_profiles: List = []
    required_ids: set = set()
    if args.profile or args.require_profile:
        available = load_profiles()
        editions = load_profile_editions()
        resolved_selected = _resolve_profiles(args.profile, available, editions, t)
        resolved_required = _resolve_profiles(args.require_profile, available, editions, t)
        if resolved_selected is None or resolved_required is None:
            return 2  # an unknown profile was named; the error was already printed
        selected_profiles = resolved_selected
        # Requiring a profile implies evaluating it, so the two flags compose: a profile whose
        # requirements were never tested cannot be said to have passed.
        required_ids = {profile.id for profile in resolved_required}
        for profile in resolved_required:
            if profile not in selected_profiles:
                selected_profiles.append(profile)

    try:
        ports = parse_ports(args.port) if args.port else ()
        targets, errors = build_targets(
            args.targets, files=[Path(f) for f in args.file], ports=ports
        )
    except TargetError as exc:
        print(exc, file=sys.stderr)
        return 2

    for error in errors:
        print(error, file=sys.stderr)
    if not targets:
        if not errors:
            print(t("cli.no_targets"), file=sys.stderr)
        return 2

    if args.active:
        print(t("cli.active_warning"), file=sys.stderr)
    # Progress is for a person at a terminal: on a pipe (or the MCP stream, which folds stderr
    # into stdout) it would corrupt machine output, so the banner is tty-gated. --quiet silences
    # it, --verbose adds a line per service afterwards regardless of the terminal.
    if not args.quiet and sys.stderr.isatty():
        print(t("cli.scan_start", n=len(targets)), file=sys.stderr)
    formats = [name.strip() for name in args.format.split(",") if name.strip()] or ["console"]
    try:
        report = scan(
            targets, timeout=args.timeout, language=language, plugins=plugins,
            active=args.active, config=config, concurrency=args.concurrency, sni=args.sni,
            ca_bundle=args.ca_bundle, no_trust=args.no_trust, profiles=selected_profiles,
            retries=args.retries, dns_servers=args.dns_server or None,
        )
    except PolicyError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    color = _use_colour(args)
    _emit(report, formats, args.output, t,
          color=color, summary_only=args.summary_only, notes=args.notes)
    if args.verbose and not args.quiet:
        _print_progress(report, t)

    exit_code = 0
    if args.history:
        history_path = Path(args.history)
        try:
            history.append(report, history_path)
            trend = history.trend(report, history_path)
            movement = history.summarise(report, history_path) if args.history_report else None
        except (OSError, ValueError) as exc:  # unwritable path, or a corrupt history file
            print(f"error: {exc}", file=sys.stderr)
            return 2
        print("\nGrade history:")
        for line in trend:
            print(f"  {line}")
        if movement is not None:
            print("\nEstate movement:")
            for line in movement:
                print(f"  {line}")
    if args.compare:
        try:
            baseline = load_baseline(Path(args.compare))
        except CompareError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        comparison = compare(report, baseline)
        if comparison.changes:
            print("\nChanges since the baseline:")
            for change in comparison.changes:
                print(f"  {change}")
        else:
            print("\nNo changes since the baseline.")
        if args.fail_on_regression and comparison.regressed:
            exit_code = 1
    if args.fail_on_insecure and _has_insecure_verdict(report):
        exit_code = 1
    if _profile_not_met(report, required_ids):
        exit_code = 1
    if _threshold_exceeded(report, args.fail_on):
        exit_code = 1
    return exit_code


def _print_vulnerabilities(policy: Policy) -> None:
    """List the known vulnerabilities the policy checks (for ``--list-vulnerabilities``)."""
    for vulnerability in policy.vulnerabilities():
        severity = vulnerability.get("severity", "?")
        print(f"{vulnerability.get('id', '?')}  [{severity}]")
        if vulnerability.get("name"):
            print(f"  {vulnerability['name']}")
        if vulnerability.get("description"):
            print(f"  {vulnerability['description']}")
        references = vulnerability.get("references") or []
        if references:
            print(f"  see: {', '.join(references)}")
        print()


def _has_insecure_verdict(report: MailScanReport) -> bool:
    """Whether any scanned service graded INSECURE -- the signal ``--fail-on-insecure`` gates CI
    on, independent of any baseline comparison."""
    return any(
        endpoint.verdict is Verdict.INSECURE
        for result in report.results
        for endpoint in result.endpoints
    )


def _resolve_profiles(
    selectors: List[str], available: dict, editions: dict, t: Translator
) -> Optional[list]:
    """Resolve each ``--profile``/``--require-profile`` selector to a profile, or None on the
    first unknown one (having printed the error). A selector may be comma-separated ("a,b") and
    the flag repeats, so the wizard can build either form; both fan out to the same list."""
    resolved: list = []
    for selector in selectors:
        for part in selector.split(","):
            part = part.strip()
            if not part:
                continue
            profile = available.get(part) or editions.get(part)
            if profile is None:
                print(f"error: {t('cli.unknown_profile')}: {part} (--list-profiles)",
                      file=sys.stderr)
                return None
            resolved.append(profile)
    return resolved


#: Severities from worst to least, for the graded ``--fail-on`` threshold.
_SEVERITY_ORDER: List[Severity] = [
    Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO,
]


def _report_severities(report: MailScanReport) -> List[Severity]:
    """Every finding/vulnerability severity in the report -- domain-level and per service."""
    severities: List[Severity] = []
    for result in report.results:
        severities.extend(finding.severity for finding in result.findings)
        for endpoint in result.endpoints:
            severities.extend(finding.severity for finding in endpoint.findings)
            severities.extend(vuln.severity for vuln in endpoint.vulnerabilities)
    return severities


def _threshold_exceeded(report: MailScanReport, fail_on: str) -> bool:
    """Whether any finding is at or above the ``--fail-on`` severity (never gates nothing)."""
    if fail_on == "never":
        return False
    limit = _SEVERITY_ORDER.index(Severity(fail_on))
    return any(_SEVERITY_ORDER.index(severity) <= limit for severity in _report_severities(report))


def _profile_not_met(report: MailScanReport, required: set) -> bool:
    """Whether any required profile was not met on some target: a FAIL, or a NOT_ASSESSED (a
    profile whose requirements were never tested has not passed), on any service or domain."""
    if not required:
        return False
    outcomes = []
    for result in report.results:
        outcomes.extend(result.compliance)
        for endpoint in result.endpoints:
            outcomes.extend(endpoint.compliance)
    return any(
        outcome.status is not ComplianceStatus.PASS
        for outcome in outcomes
        if outcome.profile_id in required
    )


def _use_colour(args: argparse.Namespace) -> bool:
    """Whether to colour the terminal report: --no-color off, --color on, else auto (a tty)."""
    if args.no_color:
        return False
    if args.color:
        return True
    return sys.stdout.isatty()


def _print_progress(report: MailScanReport, t: Translator) -> None:
    """One line per scanned service on standard error, for ``--verbose``."""
    endpoints = [
        (result, endpoint)
        for result in report.results
        for endpoint in result.endpoints
    ]
    total = len(endpoints)
    for index, (_result, endpoint) in enumerate(endpoints, start=1):
        status = endpoint.grade or t("cli.report.unreachable")
        print(f"[{index}/{total}] {endpoint.host}:{endpoint.port}: {status}", file=sys.stderr)


def _export_policy(destination: Path, config: Optional[Path], t: Translator) -> int:
    """Write the effective policy (the ``--config`` source, or the bundled one) to a file.

    Refuses to overwrite an existing file (half-clobbering somebody's edited policy is worse
    than stopping), and reports a write or read failure cleanly rather than as a traceback.
    """
    source = config if config is not None else default_policy_path()
    if destination.exists():
        print(f"error: {t('cli.export_exists', path=destination)}", file=sys.stderr)
        return 2
    try:
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(source.read_text(encoding="utf-8"), encoding="utf-8")
    except OSError as exc:  # unreadable --config source, or an unwritable destination
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(t("cli.export_wrote", path=destination), file=sys.stderr)
    return 0
