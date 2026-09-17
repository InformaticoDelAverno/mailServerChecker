"""Machine-readable JSON of a scan report.

A contract for other tools: the whole :class:`~..models.MailScanReport` as JSON,
with every dataclass a JSON object, every enum its string value and every ``bytes``
its hex. The keys stay in English on purpose, so a parser reads the same fields
whatever ``--lang`` a human report was written in.
"""

from __future__ import annotations

import dataclasses
import json
from enum import Enum
from typing import Any

from ..models import MailScanReport


def to_jsonable(value: Any) -> Any:
    """Turn a dataclass tree into something :func:`json.dumps` accepts."""
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {
            field.name: to_jsonable(getattr(value, field.name))
            for field in dataclasses.fields(value)
        }
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, (list, tuple)):
        return [to_jsonable(item) for item in value]
    if isinstance(value, dict):
        return {str(key): to_jsonable(item) for key, item in value.items()}
    return value


def render(report: MailScanReport) -> str:
    """The report as an indented JSON string."""
    return json.dumps(to_jsonable(report), indent=2, ensure_ascii=False)
