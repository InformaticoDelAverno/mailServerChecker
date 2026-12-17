"""Command line interface for mailServerChecker.

Parses the target specifications, runs the scan and renders the report in the
chosen formats.

Exit codes (the same scheme as the sibling checkers, and printed in ``--help``):

===  ==========================================================================
0    every target was scanned and no gate was crossed
1    a gate was crossed: a finding or vulnerability at or above ``--fail-on``, a
     required profile not met, a regression (``--fail-on-regression``) or an
     insecure service (``--fail-on-insecure``)
2    the command line was invalid, or a file (policy, report, history) could not
     be read or written
3    at least one target or service could not be scanned (and no gate was crossed)
130  the run was interrupted (Ctrl+C)
===  ==========================================================================

A gate outranks an unreachable service: a run that found a critical vulnerability on
one MX and could not reach the other exits 1, because the finding is what CI has to
stop on.

Every diagnostic this module prints goes through the message catalogue, so a run with
``--lang es`` answers in Spanish all the way down to its error output. What travels as
an argument is data and is left exactly as it is: a path, an identifier, a format or
profile name, a grade, and the text of an exception raised elsewhere.
"""

from __future__ import annotations

import argparse
import functools
import ipaddress
import math
import re
import shutil
import sys
import time
from pathlib import Path
from typing import IO, Any, Dict, List, NoReturn, Optional, Sequence, Tuple

from . import PRODUCT_NAME, __version__, history, reanalysis, reporting, sanitize, wizard
from .assessment import target_verdict
from .compare import compare
from .compliance import ComplianceError, load_profile_editions, load_profiles
from .errors import MAX_NUMBER_DIGITS, TranslatableError, file_reason
from .explain import Explanation, builtin_plugins, explain, load_citations
from .history import HistoryError
from .i18n import LANGUAGES, Translator, resolve_language
from .messages import MESSAGES
from .models import (
    INVALID_TARGET,
    ComplianceStatus,
    MailScanReport,
    MailTarget,
    MailTargetResult,
    Severity,
    Verdict,
)
from .pki.certificates import load_trust_store
from .plugins import Plugin, load_plugins
from .plugins.runner import plugin_text
from .policy import ENV_VAR, Policy, PolicyError, find_policy_path
from .reanalysis import ReanalysisError
from .reporting.explanation import render as render_explanation
from .scanner import scan
from .starttls import DEFAULT_TIMEOUT
from .targets import TargetError, build_targets, name_too_long, parse_ports
from .vulnerabilities import ACTIVE_PROBE_VULNERABILITIES, active_text, version_products

__all__ = ["EXIT_FINDINGS", "EXIT_INTERRUPTED", "EXIT_OK", "EXIT_SCAN_ERROR", "EXIT_USAGE",
           "build_parser", "main"]

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2
EXIT_SCAN_ERROR = 3
#: A run stopped by Ctrl+C: 128 + SIGINT, what a shell reports for it.
EXIT_INTERRUPTED = 130

#: Help-ish arguments that argparse would otherwise REJECT: '--h' is ambiguous (it
#: matches --help, --history, --history-report), and '-help' / '-?' are not options at
#: all. Intercepted wherever they appear, as '-h' is.
_HELP_REQUESTS = frozenset({"--h", "-help", "-?"})

#: Other spellings a format answers to. ``txt`` is what the sibling checkers call the
#: plain-text file report, so a command line moved between them keeps working.
FORMAT_ALIASES: Dict[str, str] = {"txt": "text"}

#: The formats a program reads. When one of them is on standard output, nothing a person
#: reads (the comparison, the history) may be appended to it: that goes to standard error.
#: HTML is in the list too -- a paragraph after ``</html>`` is a broken document as well.
MACHINE_FORMATS = frozenset({"json", "csv", "sarif", "openmetrics", "inventory", "html"})

#: What an explanation can be written as. It is not the report of a scan, so the
#: formats whose shape is "one scanned service per row" have nothing to carry here.
EXPLAIN_FORMATS = ("console", "text", "json", "html")


#: The places ``--config`` is looked for when it is not given, between the environment
#: variable and the bundled copy (see :mod:`.policy`), as the help names them.
_SEARCHED_PATHS = (
    "./mail-server-checker.json, ~/.config/mail-server-checker/algorithms.json, "
    "/etc/mail-server-checker/algorithms.json"
)


class _HelpFormatter(argparse.RawDescriptionHelpFormatter):
    """Keeps the description and the examples verbatim, widens the help column, and opens the
    usage line with ``usage_prefix`` -- the run's language, not argparse's English."""

    def __init__(self, prog: str, usage_prefix: str = "usage: ") -> None:
        width = shutil.get_terminal_size(fallback=(100, 24)).columns
        super().__init__(prog, max_help_position=30, width=max(80, min(width, 110)))
        self._usage_prefix = usage_prefix

    def add_usage(self, usage: Optional[str], actions: Any, groups: Any,
                  prefix: Optional[str] = None) -> None:
        super().add_usage(usage, actions, groups, self._usage_prefix if prefix is None else prefix)


#: argparse's own error messages, as patterns, and the catalogue key that says each one in the
#: run's language (the captured parts are the option names and values, kept as written).
_ARGPARSE_ERRORS: Tuple[Tuple[re.Pattern[str], str], ...] = tuple(
    (re.compile(pattern), key) for pattern, key in (
        (r"unrecognized arguments: (?P<a>.*)", "cli.ap.unrecognized"),
        (r"the following arguments are required: (?P<a>.*)", "cli.ap.required"),
        (r"argument (?P<a>.+?): expected one argument", "cli.ap.one_value"),
        (r"argument (?P<a>.+?): expected at least one argument", "cli.ap.one_value"),
        (r"argument (?P<a>.+?): invalid (?:\w+ )?value: (?P<b>.*)", "cli.ap.invalid_value"),
        (r"argument (?P<a>.+?): invalid choice: (?P<b>.*?)(?: \(choose from (?P<c>.*)\))?$",
         "cli.ap.invalid_choice"),
        (r"argument (?P<a>.+?): ignored explicit argument (?P<b>.*)", "cli.ap.no_value"),
        (r"ambiguous option: (?P<a>\S+) could match (?P<b>.*)", "cli.ap.ambiguous"),
        # last: a value refused by this tool's own check, already in the run's language
        (r"argument (?P<a>.+?): (?P<b>.*)", "cli.ap.argument"),
    )
)

#: The longest ``-t`` the command line takes, in seconds: far beyond any server worth waiting
#: for, and far below what the clocks of the sockets and the time budgets can hold (``-t 1e12``
#: ended in an ``OverflowError`` in the middle of the scan, R21-03).
MAX_TIMEOUT = 3600

def _whole_number(t: Translator) -> Any:
    """The ``type`` of a whole-number option (``-c``, ``-r``, ``--expiry-window``): ``int``,
    but a number of thousands of digits is said to be too long, never quoted back; anything
    else that is no whole number is refused in argparse's words, translated. The range is
    checked after parsing (:func:`_number_error`)."""
    def integer(text: str) -> int:
        if len(text.strip().lstrip("+-")) > MAX_NUMBER_DIGITS:
            raise argparse.ArgumentTypeError(t("err.file.number_too_long"))
        return int(text)
    return integer


def _seconds(t: Translator) -> Any:
    """The ``type`` of ``-t``: ``float``, with a number of thousands of digits said to be too
    long, as every other number of the command line is (never read as infinity)."""
    def seconds(text: str) -> float:
        if len(text.strip().lstrip("+-")) > MAX_NUMBER_DIGITS:
            raise argparse.ArgumentTypeError(t("err.file.number_too_long"))
        return float(text)
    return seconds


#: The whole-number options checked after parsing: their least and greatest value and the
#: refusal of anything outside, in the run's language -- the limits every tool of the family
#: shares (R23-mail-04).
_COUNTS = (("concurrency", 1, 1000, "cli.err.concurrency"),
           ("retries", 0, 10, "cli.err.retries"),
           ("expiry_window", 0, 36500, "cli.err.expiry_window"))


def _number_error(args: argparse.Namespace, t: Translator) -> Optional[str]:
    """Why a number of the command line is no value a run can use, or ``None``: ``-t``
    finite, above 0 and at most :data:`MAX_TIMEOUT` (R21-03); ``-c``, ``-r`` and
    ``--expiry-window`` within :data:`_COUNTS`. Said as argparse says its own errors."""
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        # 0, a negative, inf or nan is no time limit a scan can keep
        return t("cli.err.timeout")
    if args.timeout > MAX_TIMEOUT:
        return t("cli.err.timeout_max", max=MAX_TIMEOUT)
    for name, least, most, key in _COUNTS:
        if not least <= getattr(args, name) <= most:
            return t(key)
    return None


def _argparse_message(message: str, t: Translator) -> str:
    """One of argparse's error messages in the run's language (as it came when unknown)."""
    for pattern, key in _ARGPARSE_ERRORS:
        match = pattern.match(message)
        if match is not None:
            parts = {name: value or "" for name, value in match.groupdict().items()}
            return t(key, **parts)
    return message


class _Parser(argparse.ArgumentParser):
    """argparse, speaking the run's language: its section titles, the usage line, the help
    option and its error messages come from the catalogue, not from argparse's English."""

    def __init__(self, *args: Any, translator: Translator, **kwargs: Any) -> None:
        self._t = translator
        super().__init__(*args, **kwargs)

    def error(self, message: str) -> NoReturn:
        self.print_usage(sys.stderr)
        self.exit(EXIT_USAGE, self._t("cli.ap.error", prog=self.prog,
                                      message=_argparse_message(message, self._t)) + "\n")


def _prescan_language(argv: Sequence[str]) -> Optional[str]:
    """Read ``--lang`` off raw argv before argparse builds its translated help."""
    for index, token in enumerate(argv):
        if token == "--lang":
            return argv[index + 1] if index + 1 < len(argv) else None
        if token.startswith("--lang="):
            return token.split("=", 1)[1]
    return None


def _reason(exc: Exception, t: Translator) -> str:
    """What went wrong, in the language of the run.

    A refusal this tool raises carries a catalogue key and its arguments, so it is
    said in the language that was asked for -- a file's operating-system error too,
    through :func:`errors.file_reason`. Anything else is quoted as it arrived.
    """
    return exc.localised(t) if isinstance(exc, TranslatableError) else str(exc)


def _format_help(t: Translator) -> str:
    """The help of ``--format``, built from the formats the tool really has, so the two
    cannot drift apart again (the list it used to print had three of seven)."""
    names = ", ".join(f"{name} ({t(f'cli.fmt.{name}')})" for name in reporting.FORMATS)
    return t("cli.h.format", formats=names)


def build_parser(t: Translator) -> argparse.ArgumentParser:
    """Build the argument parser with its help text in the chosen language."""
    parser = _Parser(
        prog="mail-server-checker",
        description=t("cli.desc"),
        epilog=t("cli.epilog"),
        formatter_class=functools.partial(_HelpFormatter, usage_prefix=t("cli.ap.usage")),
        add_help=False,
        translator=t,
    )
    parser._positionals.title = t("cli.ap.positionals")
    parser._optionals.title = t("cli.ap.options")
    parser.add_argument("-h", "--help", action="help", help=t("cli.h.help"))
    parser.add_argument("targets", nargs="*", metavar=t("cli.mv.target"),
                        help=t("cli.h.targets"))
    parser.add_argument("-w", "--wizard", action="store_true", help=t("cli.h.wizard"))
    parser.add_argument("--lang", metavar=t("cli.mv.lang"), help=t("cli.h.lang"))
    parser.add_argument("--version", action="store_true", help=t("cli.h.version"))

    sources = parser.add_argument_group(t("cli.grp.sources"))
    sources.add_argument("-f", "--file", action="append", default=[],
                         metavar=t("cli.mv.file"), help=t("cli.h.file"))
    sources.add_argument("-p", "--port", metavar=t("cli.mv.ports"), help=t("cli.h.port"))

    scanning = parser.add_argument_group(t("cli.grp.scanning"))
    scanning.add_argument("-t", "--timeout", type=_seconds(t), default=DEFAULT_TIMEOUT,
                          metavar=t("cli.mv.seconds"), help=t("cli.h.timeout"))
    scanning.add_argument("-c", "--concurrency", type=_whole_number(t), default=1,
                          metavar=t("cli.mv.n"), help=t("cli.h.concurrency"))
    scanning.add_argument("-r", "--retries", type=_whole_number(t), default=1,
                          metavar=t("cli.mv.n"), help=t("cli.h.retries"))
    scanning.add_argument("--active", action="store_true", help=t("cli.h.active"))
    scanning.add_argument("--sni", metavar=t("cli.mv.name"), help=t("cli.h.sni"))
    scanning.add_argument("--ca-bundle", metavar=t("cli.mv.file"), help=t("cli.h.ca_bundle"))
    scanning.add_argument("--no-trust", action="store_true", help=t("cli.h.no_trust"))
    scanning.add_argument("--dns-server", action="append", default=[],
                          metavar=t("cli.mv.addr"), help=t("cli.h.dns_server"))

    policy = parser.add_argument_group(t("cli.grp.policy"))
    policy.add_argument("--config", metavar=t("cli.mv.file"),
                        help=t("cli.h.config", env_var=ENV_VAR, paths=_SEARCHED_PATHS))
    policy.add_argument("--export-policy", metavar=t("cli.mv.file"),
                        help=t("cli.h.export_policy", env_var=ENV_VAR, paths=_SEARCHED_PATHS))
    policy.add_argument("--show-policy", action="store_true", help=t("cli.h.show_policy"))
    policy.add_argument("--plugin-dir", action="append", default=[],
                        metavar=t("cli.mv.dir"), help=t("cli.h.plugin_dir"))
    policy.add_argument("--list-plugins", action="store_true", help=t("cli.h.list_plugins"))
    policy.add_argument("--list-vulnerabilities", action="store_true",
                        help=t("cli.h.list_vulnerabilities"))
    policy.add_argument("--list-profiles", action="store_true",
                        help=t("cli.h.list_profiles"))
    policy.add_argument("--explain", action="append", default=[], metavar=t("cli.mv.id"),
                        help=t("cli.h.explain"))

    output = parser.add_argument_group(t("cli.grp.output"))
    output.add_argument("--format", dest="formats", action="append", default=[],
                        metavar=t("cli.mv.fmt"), help=_format_help(t))
    output.add_argument("-o", "--output", metavar=t("cli.mv.path"), help=t("cli.h.output"))
    output.add_argument("--color", choices=["auto", "always", "never"], default="auto",
                        help=t("cli.h.color"))
    output.add_argument("--no-color", action="store_true", help=t("cli.h.no_color"))
    output.add_argument("-s", "--summary-only", action="store_true",
                        help=t("cli.h.summary_only"))
    output.add_argument("--notes", action="store_true", help=t("cli.h.notes"))
    output.add_argument("--no-config-suggestions", action="store_true",
                        help=t("cli.h.no_config_suggestions"))
    output.add_argument("--expiry-window", type=_whole_number(t),
                        default=reporting.DEFAULT_EXPIRY_WINDOW,
                        metavar=t("cli.mv.days"), help=t("cli.h.expiry_window"))
    output.add_argument("-q", "--quiet", action="store_true", help=t("cli.h.quiet"))
    output.add_argument("-v", "--verbose", action="store_true", help=t("cli.h.verbose"))

    behaviour = parser.add_argument_group(t("cli.grp.behaviour"))
    behaviour.add_argument("--history", metavar=t("cli.mv.file"), help=t("cli.h.history"))
    behaviour.add_argument("--history-report", action="store_true",
                           help=t("cli.h.history_report"))
    behaviour.add_argument("--compare", metavar=t("cli.mv.file"), help=t("cli.h.compare"))
    behaviour.add_argument("--reanalyse", action="append", default=[],
                           metavar=t("cli.mv.file"), help=t("cli.h.reanalyse"))
    behaviour.add_argument("--fail-on-regression", action="store_true",
                           help=t("cli.h.fail_on_regression"))
    behaviour.add_argument("--fail-on-insecure", action="store_true",
                           help=t("cli.h.fail_on_insecure"))
    behaviour.add_argument("--profile", action="append", default=[], metavar=t("cli.mv.id"),
                           help=t("cli.h.profile"))
    behaviour.add_argument("--require-profile", action="append", default=[],
                           metavar=t("cli.mv.id"), help=t("cli.h.require_profile"))
    behaviour.add_argument("--fail-on", choices=["never", "critical", "high", "medium", "low",
                                                 "info"],
                           default="never", help=t("cli.h.fail_on"))
    return parser


def _normalise_formats(values: Sequence[str]) -> List[str]:
    """Every ``--format`` value, split on commas, lower-cased, aliases resolved and
    duplicates dropped, in the order given; ``console`` when none was given."""
    formats: List[str] = []
    for value in values:
        for part in value.split(","):
            name = part.strip().lower()
            name = FORMAT_ALIASES.get(name, name)
            if name and name not in formats:
                formats.append(name)
    return formats or ["console"]


def _check_formats(formats: Sequence[str], valid: Sequence[str], t: Translator) -> bool:
    """Whether every format is one of ``valid``; the first that is not is refused on
    standard error, naming the ones that are."""
    for name in formats:
        if name not in valid:
            print(t("cli.err.unknown_format", name=name, valid=", ".join(valid)),
                  file=sys.stderr)
            return False
    return True


def _destination(output: Optional[str], fmt: str) -> Optional[Path]:
    """Where one format goes: a file under ``-o``, or ``None`` for standard output.

    ``console`` is the screen, ``-o`` or not, and ``-o -`` is standard output by name.
    The format's extension is appended to ``output`` unless the name already carries
    it, so ``-o report --format html`` writes ``report.html`` and ``-o report.html`` is
    left as-is (never doubled). With several formats a shared base name resolves to one
    distinct file per format."""
    if not output or output == "-" or fmt == "console":
        return None
    extension = "." + reporting.extension(fmt)
    if output.lower().endswith(extension.lower()):
        return Path(output)
    return Path(output + extension)


def _write(content: str, destination: Path) -> None:
    """Write one report file, creating the directories it lives in."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(content if content.endswith("\n") else content + "\n",
                           encoding="utf-8")


def _emit(
    report: MailScanReport, formats: List[str], output: Optional[str], t: Translator,
    *, color: bool, summary_only: bool, notes: bool, quiet: bool,
    config_suggestions: bool = True,
    expiry_window: int = reporting.DEFAULT_EXPIRY_WINDOW,
) -> bool:
    """Render the report in every requested format, to the screen or to files.

    Returns False when a file could not be written (the reason is already on standard
    error), so the caller exits 2 instead of claiming a report that is not there.
    Every file written is announced on standard error -- never on standard output, which
    may be carrying a report -- unless ``quiet``. Colour is only ever applied to the
    terminal (``console``, or ``text`` when it goes to the screen) and never to a file,
    where escape codes would corrupt it.
    """
    for fmt in formats:
        destination = _destination(output, fmt)
        content = reporting.render(
            report, fmt, t, color=color and destination is None and fmt in ("console", "text"),
            summary_only=summary_only, notes=notes,
            include_config_snippet=config_suggestions, expiry_window=expiry_window,
        )
        if destination is None:
            sys.stdout.write(content if content.endswith("\n") else content + "\n")
            continue
        try:
            _write(content, destination)
        except OSError as exc:
            print(t("cli.err.could_not_write", destination=destination,
                    exc=file_reason(exc).localised(t)), file=sys.stderr)
            return False
        if not quiet:
            print(t("cli.wrote", path=destination), file=sys.stderr)
    return True


def _human_stream(formats: Sequence[str], output: Optional[str]) -> IO[str]:
    """Where the comparison and the history go: standard output when what is on it is
    a report a person reads, standard error when a program is reading it."""
    on_stdout = [fmt for fmt in formats if _destination(output, fmt) is None]
    if any(fmt in MACHINE_FORMATS for fmt in on_stdout):
        return sys.stderr
    return sys.stdout


def main(argv: Optional[List[str]] = None) -> int:
    """Entry point: resolve the language, parse arguments, scan, render.

    The conformance profiles ship with the tool and are read wherever a run needs them
    (``--profile``, ``--list-profiles``, ``--explain``, the wizard). One that cannot be read
    -- a damaged installation, or a profile folder edited by hand -- is refused here, once,
    as a sentence and exit 2, instead of escaping as a traceback that reads like a crash.
    """
    raw = list(sys.argv[1:] if argv is None else argv)
    try:
        return _run(raw)
    except ComplianceError as exc:
        t = Translator(resolve_language(_prescan_language(raw)), MESSAGES)
        print(t("cli.err.profiles", exc=exc), file=sys.stderr)
        return EXIT_USAGE
    except KeyboardInterrupt:
        # Ctrl+C, at any moment: one line and the code a shell gives a run stopped by SIGINT,
        # never a traceback (R23-mail-11)
        t = Translator(resolve_language(_prescan_language(raw)), MESSAGES)
        print(t("cli.interrupted"), file=sys.stderr)
        return EXIT_INTERRUPTED


def _run(raw: List[str]) -> int:
    """What :func:`main` runs: everything but the refusal of unreadable profiles."""
    started = time.monotonic()
    requested = _prescan_language(raw)
    language = resolve_language(requested)
    t = Translator(language, MESSAGES)
    parser = build_parser(t)
    # With no arguments, or when any argument asks for help, the help is the answer.
    if not raw or any(token in _HELP_REQUESTS for token in raw):
        parser.print_help(sys.stdout)
        return EXIT_OK
    args = parser.parse_args(raw)
    if requested is not None and requested.lower()[:2] not in LANGUAGES:
        print(t("cli.warn.unknown_lang", lang=requested, valid=", ".join(LANGUAGES)),
              file=sys.stderr)
    problem = _number_error(args, t)
    if problem is not None:
        parser.error(problem)

    if args.version:
        print(f"{PRODUCT_NAME} {__version__}")
        return EXIT_OK
    if args.wizard:
        return _wizard(t)
    if args.list_profiles:
        return _list_profiles(t)

    config = Path(args.config) if args.config else None
    if args.export_policy:
        return _export_policy(Path(args.export_policy), config, t)

    formats = _normalise_formats(args.formats)
    if len(formats) > 1 and (not args.output or args.output == "-"):
        print(t("cli.err.output_required"), file=sys.stderr)
        return EXIT_USAGE
    if args.explain:
        if not _check_formats(formats, EXPLAIN_FORMATS, t):
            return EXIT_USAGE
        return _explain(args, formats, config, language, t)
    if not _check_formats(formats, reporting.FORMATS, t):
        return EXIT_USAGE
    for server in args.dns_server:
        # A name would be resolved by the system, outside the scan's time limits and its
        # cancellation, and contradict "no name leaves by another way" (R3-07): addresses only,
        # as the web front end takes them. The MCP server runs this same check.
        try:
            ipaddress.ip_address(server)
        except ValueError:
            print(t("cli.err.bad_dns_server", value=server), file=sys.stderr)
            return EXIT_USAGE
    if args.sni and name_too_long(args.sni):
        # a name no SNI extension can carry: refused here, as a target's is (R21-03)
        print(t("cli.err.bad_sni"), file=sys.stderr)
        return EXIT_USAGE

    if args.show_policy or args.list_vulnerabilities:
        try:
            policy = Policy.load(path=config, language=language)
        except PolicyError as exc:
            print(t("cli.err.generic", exc=_reason(exc, t)), file=sys.stderr)
            return EXIT_USAGE
        if args.show_policy:
            for line in policy.describe(t):
                print(line)
        else:
            _list_vulnerabilities(policy, t)
        return EXIT_OK

    plugins, plugin_problems = load_plugins(
        [Path(directory) for directory in args.plugin_dir] or None
    )
    for problem in plugin_problems:
        print(t("cli.warn.plugin_not_loaded", problem=_reason(problem, t)), file=sys.stderr)
    if args.list_plugins:
        _list_plugins(plugins, t)
        return EXIT_OK

    selected_profiles: List = []
    required_ids: set = set()
    if args.profile or args.require_profile:
        available = load_profiles()
        editions = load_profile_editions()
        resolved_selected = _resolve_profiles(args.profile, available, editions, t)
        resolved_required = _resolve_profiles(args.require_profile, available, editions, t)
        if resolved_selected is None or resolved_required is None:
            return EXIT_USAGE  # an unknown profile was named; the error was already printed
        selected_profiles = resolved_selected
        # Requiring a profile implies evaluating it, so the two flags compose: a profile whose
        # requirements were never tested cannot be said to have passed.
        required_ids = {profile.id for profile in resolved_required}
        for profile in resolved_required:
            if profile not in selected_profiles:
                selected_profiles.append(profile)

    if args.history_report and not args.history:
        print(t("cli.warn.history_report_alone"), file=sys.stderr)
    if args.output and all(fmt == "console" for fmt in formats):
        print(t("cli.warn.output_console"), file=sys.stderr)

    command_line = " ".join(["mail-server-checker", *raw])
    if args.reanalyse:
        # Re-judging a stored report is not a scan with a different source: there is no
        # network leg at all, so a target or a target file given alongside it would be
        # silently ignored -- and an ignored target is a service somebody believes was
        # audited. Refuse instead, and say which of the two to drop.
        if args.targets or args.file:
            print(t("cli.err.reanalyse_conflict"), file=sys.stderr)
            return EXIT_USAGE
        # A history is a series of observations, one per scan. A reanalysis observes
        # nothing new: appending it would date old observations today and make the trend
        # show a change nobody measured.
        if args.history:
            print(t("cli.err.reanalyse_history"), file=sys.stderr)
            return EXIT_USAGE
        try:
            report = reanalysis.reanalyse(
                [Path(name) for name in args.reanalyse], language=language, config=config,
                profiles=selected_profiles, t=t,
            )
        except (ReanalysisError, PolicyError) as exc:
            print(t("cli.err.generic", exc=_reason(exc, t)), file=sys.stderr)
            return EXIT_USAGE
        _stamp(report, command_line, started)
        return _finish(report, args, formats, t, required_ids)

    try:
        ports = parse_ports(args.port) if args.port else ()
        targets, errors = build_targets(
            args.targets, files=[Path(f) for f in args.file], ports=ports
        )
    except TargetError as exc:
        print(t("cli.err.generic", exc=_reason(exc, t)), file=sys.stderr)
        return EXIT_USAGE

    # beside a valid target, a refused one is still reported (as not scanned); alone, the
    # run stops after saying why each was refused (R23-mail-01)
    for error in errors:
        message = error.localised(t)
        print(t("cli.warn.invalid_target", message=message) if targets
              else t("cli.warn.invalid_target_alone", message=message), file=sys.stderr)
    if not targets:
        # each refused target has said why above; then why nothing runs (R22-mail-07)
        print(t("cli.err.no_valid_target") if errors else t("cli.no_targets"), file=sys.stderr)
        return EXIT_USAGE

    if args.ca_bundle and not args.no_trust and not load_trust_store(args.ca_bundle):
        # A bundle that does not exist, cannot be read or holds no certificate is a mistake,
        # not an empty store: scanning would validate against nothing (R5-02).
        print(t("cli.err.ca_bundle", path=args.ca_bundle), file=sys.stderr)
        return EXIT_USAGE
    if args.active:
        print(t("cli.active_warning"), file=sys.stderr)
    # Progress is for a person at a terminal: on a pipe (or the MCP stream, which folds stderr
    # into stdout) it would corrupt machine output, so the banner is tty-gated. --quiet silences
    # it, --verbose adds a line per service afterwards regardless of the terminal.
    if not args.quiet and sys.stderr.isatty():
        banner = "cli.scan_start_one" if len(targets) == 1 else "cli.scan_start_many"
        print(t(banner, n=len(targets)), file=sys.stderr)
    try:
        report = scan(
            targets, timeout=args.timeout, language=language, plugins=plugins,
            active=args.active, config=config, concurrency=args.concurrency, sni=args.sni,
            ca_bundle=args.ca_bundle, no_trust=args.no_trust, profiles=selected_profiles,
            retries=args.retries, dns_servers=args.dns_server or None,
        )
    except PolicyError as exc:
        print(t("cli.err.generic", exc=_reason(exc, t)), file=sys.stderr)
        return EXIT_USAGE
    report.results.extend(_invalid_target(error, t) for error in errors)
    _stamp(report, command_line, started)
    return _finish(report, args, formats, t, required_ids)


def _stamp(report: MailScanReport, command_line: str, started: float) -> None:
    """Record what produced the report -- the command and how long it took -- so a JSON
    report found months later says where it came from (the policy it was judged by is
    recorded by whatever judged it)."""
    report.command_line = command_line
    report.duration_ms = int((time.monotonic() - started) * 1000)


def _wizard(t: Translator) -> int:
    """Build a command by asking, then run it (``--wizard``)."""
    if not sys.stdin.isatty():
        print(t("cli.wizard_needs_tty"), file=sys.stderr)
        return EXIT_USAGE
    profiles = load_profiles()
    profile_labels = {
        pid: f"{p.name} ({p.authority_for(t.language)})"
        + (f", {p.edition_for(t.language)}" if p.edition else "")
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
    return main(built) if built is not None else EXIT_OK


def _finish(
    report: MailScanReport, args: argparse.Namespace, formats: List[str], t: Translator,
    required_ids: set,
) -> int:
    """Render a finished report and apply every gate, whatever produced it.

    A scan and a ``--reanalyse`` both end here, so the two answer the same way: the same
    formats, the same ``--history``/``--compare``, and the same exit codes. Re-judging a
    stored report with today's policy is only worth having if CI can gate on it exactly as
    it gates on a scan.
    """
    # The baseline is read before anything is written: a CI step that writes this run's report
    # over its own baseline (``-o base.json --compare base.json``) must compare against the
    # previous run, never against itself -- which would hide every regression.
    baseline: Optional[Dict[str, Any]] = None
    if args.compare:
        try:
            # validated exactly as --reanalyse validates a report (R23-mail-14)
            baseline = reanalysis.read_baseline(
                Path(args.compare), Path(args.config) if args.config else None)
        except (ReanalysisError, PolicyError) as exc:
            print(t("cli.err.generic", exc=_reason(exc, t)), file=sys.stderr)
            return EXIT_USAGE
    if not _emit(report, formats, args.output, t,
                 color=_use_colour(args), summary_only=args.summary_only, notes=args.notes,
                 quiet=args.quiet, config_suggestions=not args.no_config_suggestions,
                 expiry_window=args.expiry_window):
        return EXIT_USAGE
    if args.verbose and not args.quiet:
        _print_progress(report, t)

    human = _human_stream(formats, args.output)
    regressed = False
    if args.history:
        history_path = Path(args.history)
        try:
            history.append(report, history_path)
            if args.history_report:
                trend = history.trend(report, history_path)
                movement = history.summarise(report, history_path, t)
        except HistoryError as exc:
            print(t("cli.err.generic", exc=_reason(exc, t)), file=sys.stderr)
            return EXIT_USAGE
        if args.history_report:
            print(f"\n{t('cli.history.trend')}", file=human)
            for line in trend:  # each line names a target: the server's words, made safe
                print(f"  {sanitize.text(line)}", file=human)
            print(f"\n{t('cli.history.movement')}", file=human)
            for line in movement:
                print(f"  {sanitize.text(line)}", file=human)
    if baseline is not None:
        comparison = compare(report, baseline, t)
        if comparison.changes:
            print(f"\n{t('cli.compare.changes')}", file=human)
            for change in comparison.changes:
                print(f"  {sanitize.text(change)}", file=human)
        else:
            print(f"\n{t('cli.compare.none')}", file=human)
        regressed = args.fail_on_regression and comparison.regressed

    if regressed:
        return EXIT_FINDINGS
    if args.fail_on_insecure and _has_insecure_verdict(report):
        return EXIT_FINDINGS
    if _profile_not_met(report, required_ids):
        return EXIT_FINDINGS
    if _threshold_exceeded(report, args.fail_on):
        return EXIT_FINDINGS
    if _scan_incomplete(report):
        return EXIT_SCAN_ERROR
    return EXIT_OK


def _explain(
    args: argparse.Namespace, formats: List[str], config: Optional[Path], language: str,
    t: Translator,
) -> int:
    """Answer every ``--explain <id>`` and exit, with no target and no network leg.

    A query like ``--list-profiles``: it reads the policy (the ``--config`` one when given),
    the bundled profiles and the citation index, and says what each identifier is. Every
    namespace is consulted, so an identifier that names two things is answered twice rather
    than half-answered. An identifier the tool cannot name is refused on standard error --
    naming the options that list what it does know -- and makes the whole run exit 2, while
    the identifiers it did recognise are still answered: a typo in one of five should not
    take the other four away.
    """
    try:
        policy = Policy.load(path=config, language=language)
    except PolicyError as exc:
        print(t("cli.err.generic", exc=_reason(exc, t)), file=sys.stderr)
        return EXIT_USAGE
    profiles = load_profiles()
    editions = load_profile_editions()
    citations = load_citations()
    ordered = [profiles[profile_id] for profile_id in sorted(profiles)]

    found: List[Explanation] = []
    unknown: List[str] = []
    for identifier in args.explain:
        matches = explain(identifier, policy=policy, profiles=ordered, editions=editions,
                          citations=citations, t=t)
        found.extend(matches)
        if not matches:
            unknown.append(identifier)

    if found:
        for fmt in formats:
            rendered = render_explanation(found, fmt, t)
            destination = _destination(args.output, fmt)
            if destination is None:
                sys.stdout.write(rendered)
                continue
            try:
                _write(rendered, destination)
            except OSError as exc:
                print(t("cli.err.could_not_write", destination=destination,
                        exc=file_reason(exc).localised(t)), file=sys.stderr)
                return EXIT_USAGE
            if not args.quiet:
                print(t("cli.wrote", path=destination), file=sys.stderr)
    for identifier in unknown:
        print(t("exp.unknown", id=identifier), file=sys.stderr)
    return EXIT_USAGE if unknown else EXIT_OK


def _row(label: str, width: int, value: object) -> str:
    """One aligned ``label : value`` line of a listing."""
    return f"  {label.ljust(width)} : {value}"


def _list_profiles(t: Translator) -> int:
    """Every bundled conformance profile, as a card: who publishes it, which edition is
    in force and which others there are, what it requires at minimum, and what it is."""
    profiles = load_profiles()
    editions = load_profile_editions()
    if not profiles:
        print(t("cli.no_profiles"))
        return EXIT_OK
    # Two plain sentences rather than "profile(s)": one profile with one edition, one with
    # several, and the general case.
    header = ("cli.lp.header" if len(profiles) != 1 else
              "cli.lp.header_one_one" if len(editions) == 1 else "cli.lp.header_one")
    print(t(header, profiles=len(profiles), editions=len(editions)))
    print()
    labels = {key: t(key) for key in (
        "cli.lp.lbl_authority", "cli.lp.lbl_kind", "cli.lp.lbl_edition",
        "cli.lp.lbl_reference", "cli.lp.lbl_url", "cli.lp.lbl_editions",
        "cli.lp.lbl_minimum", "cli.lp.lbl_summary",
    )}
    width = max(len(label) for label in labels.values())
    for profile_id in sorted(profiles):
        profile = profiles[profile_id]
        print(f"{profile.id}  ·  {profile.name}")
        if profile.authority:
            print(_row(labels["cli.lp.lbl_authority"], width, profile.authority_for(t.language)))
        print(_row(labels["cli.lp.lbl_kind"], width, t(f"cli.lp.kind.{profile.kind}")))
        if profile.edition:
            print(_row(labels["cli.lp.lbl_edition"], width, profile.edition_for(t.language)))
        if profile.reference:
            print(_row(labels["cli.lp.lbl_reference"], width,
                       profile.reference_for(t.language)))
        if profile.url:
            print(_row(labels["cli.lp.lbl_url"], width, profile.url))
        others = sorted(selector for selector in editions
                        if selector.startswith(f"{profile.id}@"))
        if others:
            marked = [
                t("cli.lp.in_force", selector=selector) if editions[selector].current
                else selector
                for selector in others
            ]
            print(_row(labels["cli.lp.lbl_editions"], width, ", ".join(marked)))
        if profile.min_security_strength is not None:
            print(_row(labels["cli.lp.lbl_minimum"], width,
                       t("cli.lp.minimum_value", bits=profile.min_security_strength)))
        if profile.summary:
            print(_row(labels["cli.lp.lbl_summary"], width, profile.summary_for(t.language)))
        print()
    print(t("cli.lp.footer"))
    return EXIT_OK


def _list_plugins(plugins: Sequence[Plugin], t: Translator) -> None:
    """What would run: each plugin with its severity, kind, origin and references, in the
    reader's language where the catalogue has its words (the builtin ones)."""
    if not plugins:
        print(t("cli.no_plugins"))
        return
    print(t("cli.pl.loaded_one" if len(plugins) == 1 else "cli.pl.loaded_many",
            n=len(plugins)))
    print()
    labels = {key: t(key) for key in ("cli.pl.lbl_from", "cli.pl.lbl_references")}
    width = max(len(label) for label in labels.values())
    for plugin in plugins:
        severity = t(f"rep.severity.{plugin.severity.value}")  # a level: lower case (rule 52)
        print(f"{plugin.id}  [{severity}]  ({t(f'cli.pl.kind.{plugin.kind}')})")
        print(f"  {plugin_text(plugin, 'name', plugin.name, t)}")
        print(_row(labels["cli.pl.lbl_from"], width, plugin.source))
        if plugin.references:
            print(_row(labels["cli.pl.lbl_references"], width, ", ".join(plugin.references)))
        print()


def _list_vulnerabilities(policy: Policy, t: Translator) -> None:
    """The known vulnerabilities the tool can report (for ``--list-vulnerabilities``): the
    ones the policy matches on every scan, then the ones only a crafted ``--active`` probe
    can confirm -- those are as much a part of what a report may carry as the first.

    The policy's ids, names and descriptions come from the policy, which the language
    overlay has already translated; the active ones are worded from the catalogue."""
    known = policy.vulnerabilities()
    print(t("cli.lv.header_one" if len(known) == 1 else "cli.lv.header_many",
            n=len(known), source=policy.source))
    products = version_products(known)
    if products:
        # The version rules are the advisories written here, not every one published: a
        # version that matches none of them is not thereby known to be safe.
        print(t("cli.lv.version_coverage", products=", ".join(products)))
    print()
    for vulnerability in known:
        _print_vulnerability(
            str(vulnerability.get("id", "?")), str(vulnerability.get("severity", "?")),
            str(vulnerability.get("name", "")), str(vulnerability.get("description", "")),
            list(vulnerability.get("references") or []), t,
        )
    print(t("cli.lv.active_header", n=len(ACTIVE_PROBE_VULNERABILITIES)))
    print()
    for vuln_id, (severity, references) in ACTIVE_PROBE_VULNERABILITIES.items():
        _print_vulnerability(
            vuln_id, severity.value, active_text(t, vuln_id, "title"),
            active_text(t, vuln_id, "description"), list(references), t,
        )
    plugins = [plugin for plugin in builtin_plugins() if plugin.kind == "vulnerability"]
    print(t("cli.lv.plugin_header", n=len(plugins)))
    print()
    for plugin in plugins:
        _print_vulnerability(
            plugin.id, plugin.severity.value, plugin_text(plugin, "name", plugin.name, t),
            plugin_text(plugin, "description", plugin.description, t),
            list(plugin.references), t,
        )
    print(t("cli.lv.footer"))


def _print_vulnerability(
    vuln_id: str, severity: str, name: str, description: str, references: List[str],
    t: Translator,
) -> None:
    key = f"rep.severity.{severity}"
    print(f"{vuln_id}  [{t(key) if key in MESSAGES else severity}]")  # the run's language
    if name:
        print(f"  {name}")
    if description:
        print(f"  {description}")
    if references:
        print(f"  {t('cli.vuln.see', references=', '.join(references))}")
    print()


def _has_insecure_verdict(report: MailScanReport) -> bool:
    """Whether any scanned service graded INSECURE -- the signal ``--fail-on-insecure`` gates CI
    on, independent of any baseline comparison."""
    # A domain whose own findings make it insecure (SPF that lets anybody send as it, DNSSEC
    # that makes it unreachable) gates too, not only its services (assessment.target_verdict).
    return any(
        endpoint.verdict is Verdict.INSECURE
        for result in report.results
        for endpoint in result.endpoints
    ) or any(target_verdict(result) is Verdict.INSECURE for result in report.results)


def _invalid_target(error: TargetError, t: Translator) -> MailTargetResult:
    """A target that could not be understood, kept in the report as one not scanned -- in every
    format, and counting for the exit code like any target not scanned (never 0)."""
    spec = error.spec or "?"
    target = MailTarget(raw=spec, host=spec, discover_mx=False, ports=(), source=error.source)
    return MailTargetResult(target=target, error=f"{INVALID_TARGET}: {error.reason(t)}")


def _scan_incomplete(report: MailScanReport) -> bool:
    """Whether some service could not be scanned: an endpoint nothing answered on or only
    answered in part (``incomplete``), or a target that could not be scanned at all (its MX
    lookup failed, its scan stopped on an error, a time limit). A
    domain whose null MX says it takes no mail has no endpoint and is a complete answer."""
    return any(result.error is not None for result in report.results) or any(
        not endpoint.reachable or endpoint.incomplete
        for result in report.results
        for endpoint in result.endpoints
    )


def _resolve_profiles(
    selectors: List[str], available: dict, editions: dict, t: Translator
) -> Optional[list]:
    """Resolve each ``--profile``/``--require-profile`` selector to a profile, or None on the
    first unknown one (having printed the error). A selector may be comma-separated ("a,b") and
    the flag repeats, so the wizard can build either form; both fan out to the same list.
    ``all`` stands for every shipped profile (the edition in force of each)."""
    resolved: list = []
    for selector in selectors:
        for part in selector.split(","):
            part = part.strip()
            if not part:
                continue
            if part == "all":
                resolved.extend(
                    available[profile_id] for profile_id in sorted(available)
                    if available[profile_id] not in resolved
                )
                continue
            profile = available.get(part) or editions.get(part)
            if profile is None:
                print(t("cli.err.unknown_profile", id=part), file=sys.stderr)
                return None
            if profile not in resolved:
                resolved.append(profile)
    return resolved


#: Severities from worst to least, for the graded ``--fail-on`` threshold.
_SEVERITY_ORDER: List[Severity] = [
    Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO,
]


def _report_severities(report: MailScanReport) -> List[Severity]:
    """Every finding/vulnerability severity in the report -- domain-level and per service,
    the active-probe vulnerabilities included."""
    severities: List[Severity] = []
    for result in report.results:
        severities.extend(finding.severity for finding in result.findings)
        for endpoint in result.endpoints:
            severities.extend(finding.severity for finding in endpoint.findings)
            severities.extend(vuln.severity for vuln in endpoint.vulnerabilities
                              if vuln.counts_against_the_server)
    return severities


def _threshold_exceeded(report: MailScanReport, fail_on: str) -> bool:
    """Whether any finding is at or above the ``--fail-on`` severity (never gates nothing)."""
    if fail_on == "never":
        return False
    limit = _SEVERITY_ORDER.index(Severity(fail_on))
    return any(_SEVERITY_ORDER.index(severity) <= limit for severity in _report_severities(report))


def _profile_not_met(report: MailScanReport, required: set) -> bool:
    """Whether any required profile was not met on some target: a FAIL, or a NOT_ASSESSED (a
    profile whose requirements were never tested has not passed), on any service or domain,
    a service that could not be scanned at all, or a target it was not judged on (a
    standard never measured has not been met: not assessed, exit 1 like a failure)."""
    if not required:
        return False
    outcomes = []
    unjudged = False
    for result in report.results:
        here = [*result.compliance, *(o for e in result.endpoints for o in e.compliance)]
        outcomes.extend(here)
        unjudged = unjudged or bool(set(required) - {o.profile_id for o in here}) or not all(
            endpoint.reachable for endpoint in result.endpoints)
    return unjudged or any(
        outcome.status is not ComplianceStatus.PASS
        for outcome in outcomes
        if outcome.profile_id in required
    )


def _use_colour(args: argparse.Namespace) -> bool:
    """Whether to colour the terminal report: ``never`` (or ``--no-color``) off, ``always``
    on, ``auto`` when standard output is a terminal."""
    if args.no_color or args.color == "never":
        return False
    if args.color == "always":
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
        where = sanitize.text(f"{endpoint.host}:{endpoint.port}")  # an MX name from DNS
        print(f"[{index}/{total}] {where}: {status}", file=sys.stderr)


def _export_policy(destination: Path, config: Optional[Path], t: Translator) -> int:
    """Write the effective policy to a file: the ``--config`` source; without it, the one a
    scan would use -- the file ``$MAIL_SERVER_CHECKER_CONFIG`` names, then the searched
    places, then the bundled copy (R21-06: the help said "effective" and the bundled one was
    written while the variable chose another).

    In the order every tool of the family follows (R20-03): the source is read and validated
    exactly as a scan would use it -- a ``--config`` that is not a policy is refused with the
    same words and code as when scanning, never copied as if it were one; then an existing
    destination is refused (half-clobbering somebody's edited policy is worse than stopping);
    then the file is written, a failure naming the destination asked for.
    """
    source = config if config is not None else find_policy_path()
    try:
        Policy.load(path=source)
    except PolicyError as exc:
        print(t("cli.err.generic", exc=_reason(exc, t)), file=sys.stderr)
        return EXIT_USAGE
    if destination.exists():
        print(t("cli.err.export_exists", path=destination), file=sys.stderr)
        return EXIT_USAGE
    try:
        destination.parent.mkdir(parents=True, exist_ok=True)
        # the file as it was validated, byte for byte: the owner's layout is kept
        destination.write_text(source.read_text(encoding="utf-8"), encoding="utf-8")
    except OSError as exc:  # the destination, named as asked even when a parent is in the way
        print(t("cli.err.could_not_write", destination=destination,
                exc=file_reason(exc).localised(t)), file=sys.stderr)
        return EXIT_USAGE
    print(t("cli.export_wrote", path=destination), file=sys.stderr)
    print(t("cli.export_hint", path=destination, var=ENV_VAR), file=sys.stderr)
    return EXIT_OK
