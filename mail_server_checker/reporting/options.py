"""What shapes a human-readable report: the switches the CLI, the web front end and the
wizard hand to the ``console``/``text``/``html`` renderers.

The machine formats (CSV, SARIF, OpenMetrics) take none of these: their shape is a contract
for other tools and never changes with a presentation switch. They are per-finding formats,
and the two derived sections below are not findings. JSON takes the switches for two keys
alone: ``remediation_plan`` -- the plan is a section of the report, and a run whose human
report carries no plan must not produce JSON that carries one -- and ``expiring``, the expiry
calendar over the same window the human formats were drawn with. Both keys stay present and
possibly empty, so their shape never changes either.
"""

from __future__ import annotations

from dataclasses import dataclass

from .expiry import DEFAULT_EXPIRY_WINDOW


@dataclass
class RenderOptions:
    """The presentation switches of the human formats."""

    color: bool = False
    """Paint the terminal report with ANSI colour (``--color``)."""
    summary_only: bool = False
    """One line per service, no per-service detail (``--summary-only``). It also takes the
    fleet remediation plan away, in the human formats and in the JSON alike."""
    notes: bool = False
    """Add the policy's per-algorithm explanation to the technical detail (``--notes``)."""
    include_config_snippet: bool = True
    """Show the ready-to-paste configuration block and the suggested DNS records
    (``--no-config-suggestions`` turns it off for the console and HTML reports, and empties
    the JSON's ``remediation_plan``; the text report always carries it, being the one
    written to a file to work from)."""
    expiry_window: int = DEFAULT_EXPIRY_WINDOW
    """How many days ahead the expiry calendar looks (``--expiry-window``). It is the only
    one of these the JSON's ``expiring`` obeys, and the section is drawn whatever it is: an
    empty window still says so, because "nothing expires" and "nobody looked" must not read
    the same."""
    surface: str = "cli"
    """Who the report is for: ``"cli"`` (the default) or ``"web"``. Only the advice changes --
    the web front end has no ``--profile`` to suggest, so the HTML report tells its reader to
    pick a standard in the form instead."""
