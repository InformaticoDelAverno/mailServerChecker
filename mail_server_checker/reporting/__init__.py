"""Turning a scan report into its output formats.

One registry, one :func:`render` entry point. Human formats (``console``,
``text``, ``html``, and ``inventory``, the PCI DSS 12.3.3 document) take the translator
so they come out in the chosen language; machine formats (``json``, ``csv``, ``sarif``,
``openmetrics``) keep English keys, a stable contract for tools, and their texts (reasons,
errors, messages) in the chosen language too.
"""

from __future__ import annotations

from ..i18n import Translator
from ..models import MailScanReport
from . import csv_report, html, inventory, json_report, openmetrics, sarif, text
from .expiry import DEFAULT_EXPIRY_WINDOW
from .options import RenderOptions

#: The report formats the tool can produce.
FORMATS = ("console", "text", "html", "json", "csv", "sarif", "inventory", "openmetrics")

_EXTENSIONS = {
    # Not "txt": console and text are two formats, and a download of each must not be
    # named the same.
    "console": "console.txt",
    "text": "txt",
    "html": "html",
    "json": "json",
    "csv": "csv",
    "sarif": "sarif.json",
    "inventory": "inventory.md",
    "openmetrics": "prom",
}

#: Every format's file extension, dot included: ``<name><EXTENSIONS[fmt]>``.
EXTENSIONS = {fmt: "." + suffix for fmt, suffix in _EXTENSIONS.items()}

__all__ = [
    "DEFAULT_EXPIRY_WINDOW", "EXTENSIONS", "FORMATS", "RenderOptions", "extension", "render",
]


def extension(fmt: str) -> str:
    """The file extension for a format (for ``-o`` with several formats)."""
    return _EXTENSIONS.get(fmt, "txt")


def render(
    report: MailScanReport, fmt: str, translator: Translator,
    *, color: bool = False, summary_only: bool = False, notes: bool = False,
    include_config_snippet: bool = True, expiry_window: int = DEFAULT_EXPIRY_WINDOW,
    surface: str = "cli",
) -> str:
    """Render ``report`` in ``fmt``. Unknown formats fall back to text.

    ``color``/``summary_only``/``notes`` shape the human-readable ``console``/``text`` report
    (terminal colour, one line per service, per-algorithm explanations);
    ``include_config_snippet`` (``--no-config-suggestions`` off) gates the suggested
    configuration and DNS records in ``console`` and ``html`` -- ``text``, the report written
    to a file to work from, always carries them. The machine formats take a stable shape and
    ignore all of these, with one exception: ``json`` carries the fleet remediation plan,
    which is a section like any other, so ``include_config_snippet`` off (the switch that
    takes the section away everywhere) leaves its ``remediation_plan`` empty; ``summary_only``
    shortens the screen, not the document. The key itself is always there.

    ``expiry_window`` (``--expiry-window``, 90 days by default) is how far ahead the expiry
    calendar looks. It shapes that one section in the three report formats and the JSON's
    ``expiring``; the per-finding formats (CSV, SARIF, OpenMetrics) have no row for a
    report-level section and ignore it.

    ``surface`` is ``"web"`` for the web front end's HTML, whose advice points at the form
    instead of at a command-line flag.
    """
    options = RenderOptions(
        color=color, summary_only=summary_only, notes=notes,
        include_config_snippet=include_config_snippet, expiry_window=expiry_window,
        surface=surface,
    )
    if fmt == "json":
        return json_report.render(report, options, translator)
    if fmt == "csv":
        return csv_report.render(report, translator)
    if fmt == "sarif":
        return sarif.render(report, translator)
    if fmt == "html":
        return html.render(report, translator, options)
    if fmt == "openmetrics":
        return openmetrics.render(report)
    if fmt == "inventory":
        return inventory.render(report, translator)
    return text.render(report, translator, options, include_config=None if fmt == "console"
                       else True)
