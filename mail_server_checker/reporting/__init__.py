"""Turning a scan report into its output formats.

One registry, one :func:`render` entry point. Human formats (``console``,
``text``) take the translator so they come out in the chosen language; machine
formats (``json``) keep English keys, a stable contract for tools. More formats
(CSV, SARIF, HTML...) plug in here as they land.
"""

from __future__ import annotations

from ..i18n import Translator
from ..models import MailScanReport
from . import csv_report, html, json_report, openmetrics, sarif, text

#: The report formats the tool can produce.
FORMATS = ("console", "text", "html", "json", "csv", "sarif", "openmetrics")

_EXTENSIONS = {
    "console": "txt",
    "text": "txt",
    "html": "html",
    "json": "json",
    "csv": "csv",
    "sarif": "sarif.json",
    "openmetrics": "prom",
}


def extension(fmt: str) -> str:
    """The file extension for a format (for ``-o`` with several formats)."""
    return _EXTENSIONS.get(fmt, "txt")


def render(
    report: MailScanReport, fmt: str, translator: Translator,
    *, color: bool = False, summary_only: bool = False, notes: bool = False,
) -> str:
    """Render ``report`` in ``fmt``. Unknown formats fall back to text.

    ``color``/``summary_only``/``notes`` shape the human-readable ``console``/``text`` report
    (terminal colour, one line per service, per-algorithm explanations); the machine formats
    take a stable shape and ignore them.
    """
    if fmt == "json":
        return json_report.render(report)
    if fmt == "csv":
        return csv_report.render(report)
    if fmt == "sarif":
        return sarif.render(report)
    if fmt == "html":
        return html.render(report, translator)
    if fmt == "openmetrics":
        return openmetrics.render(report)
    return text.render(
        report, translator, color=color, summary_only=summary_only, notes=notes
    )
