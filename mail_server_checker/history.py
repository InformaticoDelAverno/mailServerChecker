"""A rolling history of scans, for watching mail services' grades over time.

Each scan appends one compact JSON line per service (a host on a port) to a file;
reading them back, grouped by service, shows how a grade has moved. It is the
accumulating cousin of ``--compare``: ``--compare`` diffs against a single
baseline, ``--history`` keeps the whole series so a slow drift is visible, not
just the last step.

It is JSON Lines and not an array on purpose: appending to an array means
rewriting the whole file, and a scan interrupted mid-rewrite would leave you with
no history at all. Each line records only what a trend needs.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from .models import MailScanReport


def _now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def append(report: MailScanReport, path: Path) -> None:
    """Append one JSON line per service of ``report`` to the history at ``path``."""
    at = _now_iso()
    with path.open("a", encoding="utf-8") as handle:
        for result in report.results:
            for endpoint in result.endpoints:
                record = {
                    "at": at,
                    "service": f"{endpoint.host}:{endpoint.port}",
                    "domain": result.target.host if result.target.discover_mx else "",
                    "grade": endpoint.grade,
                    "verdict": endpoint.verdict.value,
                    "vulnerabilities": len(endpoint.vulnerabilities),
                }
                handle.write(json.dumps(record) + "\n")


def _load(path: Path) -> List[Dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


def trend(report: MailScanReport, path: Path) -> List[str]:
    """One line per current service: its grade across every recorded scan."""
    history = _load(path)
    lines: List[str] = []
    for result in report.results:
        for endpoint in result.endpoints:
            key = f"{endpoint.host}:{endpoint.port}"
            grades = [record["grade"] or "?" for record in history if record.get("service") == key]
            lines.append(f"{key}: {' -> '.join(grades)}")
    return lines


#: Grades from best to worst, so two of them can be compared as movement (``--history-report``).
_GRADE_ORDER = ["A+", "A", "B", "C", "D", "E", "F"]


def _rank(grade: str) -> int:
    """A grade's position, worst for anything ungraded (``?``, unknown)."""
    return _GRADE_ORDER.index(grade) if grade in _GRADE_ORDER else len(_GRADE_ORDER)


def summarise(report: MailScanReport, path: Path) -> List[str]:
    """How the estate moved across the recorded scans: a headline count, then, for each current
    service with at least two recorded scans, its first grade, its last, and the direction.

    Where ``trend`` lays out the whole series, this reads the *movement* between the earliest and
    latest recorded scan -- what ``--history-report`` prints on top of ``--history``.
    """
    history = _load(path)
    improved = regressed = held = 0
    moves: List[str] = []
    for result in report.results:
        for endpoint in result.endpoints:
            key = f"{endpoint.host}:{endpoint.port}"
            grades = [record["grade"] or "?" for record in history if record.get("service") == key]
            if len(grades) < 2:
                continue  # a single recorded scan has no movement to report
            first, last = grades[0], grades[-1]
            if _rank(last) < _rank(first):
                direction, improved = "improved", improved + 1
            elif _rank(last) > _rank(first):
                direction, regressed = "regressed", regressed + 1
            else:
                direction, held = "unchanged", held + 1
            moves.append(f"{key}: {first} -> {last} ({direction})")
    return [f"{improved} improved, {regressed} regressed, {held} unchanged", *moves]
