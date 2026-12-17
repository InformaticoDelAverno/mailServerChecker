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
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .errors import TranslatableError, expected, file_reason
from .i18n import DEFAULT_LANGUAGE, Translator
from .messages import MESSAGES
from .models import MailScanReport, now_iso

__all__ = ["HistoryError", "append", "read", "summarise", "trend"]

_DEFAULT = Translator(DEFAULT_LANGUAGE, MESSAGES)


class HistoryError(TranslatableError):
    """The history file could not be read or written."""


def append(report: MailScanReport, path: Path) -> None:
    """Append one JSON line per service of ``report`` to the history at ``path``.

    The directory is created if it is missing. Opened in append mode, so two runs finishing
    at once interleave whole lines rather than corrupting each other. A file whose last line
    was cut short (a run killed mid-write) is given its missing line break first: otherwise
    the first new record would be glued to the broken one and lost with it.
    """
    at = now_iso()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a+b") as handle:
            handle.seek(0, 2)
            if handle.tell():
                handle.seek(-1, 2)
                if handle.read(1) != b"\n":
                    handle.write(b"\n")
            for result in report.results:
                for endpoint in result.endpoints:
                    record = {
                        "at": at,
                        "service": f"{endpoint.host}:{endpoint.port}",
                        "domain": result.target.host if result.target.discover_mx else "",
                        "grade": endpoint.grade,
                        "verdict": endpoint.verdict.value,
                        "vulnerabilities": len(endpoint.vulnerabilities),
                        # A partial scan's grade is only a ceiling: the series must say so,
                        # and a move to or from it is not an improvement (R3-03).
                        "incomplete": endpoint.incomplete,
                        "unmeasured": list(endpoint.unmeasured),
                    }
                    handle.write((json.dumps(record) + "\n").encode("utf-8"))
    except OSError as exc:
        raise HistoryError("err.history.cannot_write", path=path,
                           exc=file_reason(exc)) from exc


def read(path: Path) -> List[Dict[str, Any]]:
    """Every service record in the file, oldest first.

    A line that does not parse, or is not a record of this tool (no ``service``), is
    skipped rather than fatal: a history is written over months, and one truncated write
    -- or a line from another tool's history in the same file -- must not make the rest
    unreadable. A file that cannot be read at all -- missing, not text -- is refused by name,
    and so is a record of this tool whose grade is not text: printed, it would read ``True``
    or ``5`` where a grade goes (R21).
    """
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:  # a file that is not text says so (R20-01)
        raise HistoryError("err.history.cannot_read", path=path,
                           exc=file_reason(exc)) from exc
    records: List[Dict[str, Any]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except (ValueError, RecursionError):  # a line nested beyond reason is not a record
            continue
        if isinstance(record, dict) and isinstance(record.get("service"), str):
            if not isinstance(record.get("grade") or "", str):
                raise HistoryError("err.history.cannot_read", path=path,
                                   exc=expected("grade"))
            records.append(record)
    return records


def _records(history: List[Dict[str, Any]], service: str) -> List[Dict[str, Any]]:
    """One service's records, oldest first."""
    return [record for record in history if record["service"] == service]


def _shown(record: Dict[str, Any]) -> str:
    """A recorded grade as the report printed it: ``?`` ungraded, ``≤A+`` for a partial scan
    (its grade is a ceiling)."""
    grade = str(record.get("grade") or "?")
    return f"≤{grade}" if record.get("incomplete") is True and grade != "?" else grade


def _grades(history: List[Dict[str, Any]], service: str) -> List[str]:
    """One service's recorded grades, oldest first, as :func:`_shown` writes them."""
    return [_shown(record) for record in _records(history, service)]


def trend(report: MailScanReport, path: Path) -> List[str]:
    """One line per current service: its grade across every recorded scan."""
    history = read(path)
    lines: List[str] = []
    for result in report.results:
        for endpoint in result.endpoints:
            key = f"{endpoint.host}:{endpoint.port}"
            grades = _grades(history, key)
            lines.append(f"{key}: {' -> '.join(grades)}")
    return lines


#: Grades from best to worst, so two of them can be compared as movement (``--history-report``).
_GRADE_ORDER = ["A+", "A", "B", "C", "D", "E", "F"]


def _rank(grade: str) -> int:
    """A grade's position, worst for anything ungraded (``?``, unknown)."""
    return _GRADE_ORDER.index(grade) if grade in _GRADE_ORDER else len(_GRADE_ORDER)


def _bounds(record: Dict[str, Any]) -> Tuple[int, int]:
    """``(best, worst)`` rank a record allows: its grade, or anything below a partial scan's."""
    best = _rank(str(record.get("grade") or "?"))
    return best, (len(_GRADE_ORDER) if record.get("incomplete") is True else best)


def summarise(
    report: MailScanReport, path: Path, t: Optional[Translator] = None,
) -> List[str]:
    """How the estate moved across the recorded scans: a headline count, then, for each current
    service with at least two recorded scans, its first grade, its last, and the direction.

    Where ``trend`` lays out the whole series, this reads the *movement* between the earliest and
    latest recorded scan -- what ``--history-report`` prints on top of ``--history``. The words
    are the reader's (``t``, English when not given); the grades and service names are data.
    """
    tr = t or _DEFAULT
    history = read(path)
    improved = regressed = held = partial = 0
    moves: List[str] = []
    for result in report.results:
        for endpoint in result.endpoints:
            key = f"{endpoint.host}:{endpoint.port}"
            records = _records(history, key)
            if len(records) < 2:
                continue  # a single recorded scan has no movement to report
            first, last = records[0], records[-1]
            (first_best, first_worst), (last_best, last_worst) = _bounds(first), _bounds(last)
            # A partial scan's grade is a ceiling: a move is only stated when it holds whatever
            # the unmeasured part was; otherwise it is counted apart, as not comparable.
            if last_best > first_worst:
                direction, regressed = tr("cli.history.regressed"), regressed + 1
            elif last_worst < first_best:
                direction, improved = tr("cli.history.improved"), improved + 1
            elif first_worst != first_best or last_worst != last_best:
                direction, partial = tr("cli.history.not_comparable"), partial + 1
            else:
                direction, held = tr("cli.history.unchanged"), held + 1
            moves.append(tr("cli.history.moved_service", service=key, before=_shown(first),
                            after=_shown(last), direction=direction))
    headline = tr("cli.history.moved", improved=improved, regressed=regressed, held=held)
    if partial:
        headline += tr("cli.history.moved_partial", partial=partial)
    return [headline, *moves]
