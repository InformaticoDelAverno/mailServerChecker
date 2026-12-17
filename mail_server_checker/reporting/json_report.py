"""Machine-readable JSON of a scan report.

A contract for other tools: the whole :class:`~..models.MailScanReport` as JSON,
with every dataclass a JSON object, every enum its string value and every ``bytes``
its hex. The keys stay in English on purpose, so a parser reads the same fields
whatever ``--lang`` a human report was written in.

Three keys are not fields of the report. ``schema_version`` names the shape of this document
(see :data:`..models.SCHEMA_VERSION`), so a reader -- ``--reanalyse`` above all -- can
tell a document it understands from one written by a newer version, instead of guessing from
the keys it happens to find. ``remediation_plan`` is the run's changes grouped by the change
itself rather than by server; it is derived, but it is derived once, by the same function
every human format uses, so a tool that schedules the work reads exactly what the console
printed instead of regrouping the findings itself. ``expiring`` is the expiry calendar --
what runs out inside the window the report was drawn with, nearest date first, already
expired at the head -- so the tool that opens the tickets reads the same list the operator
read, counted from the same instant.

Both keys are **always there**, and empty when there is nothing to say (a run with no plan:
a single service, or the switches that take the section away; a window nothing falls inside).
A consumer must never have to tell "the key is missing" from "the answer is empty": the first
is a version or a bug to handle, the second is data.
"""

from __future__ import annotations

import dataclasses
import json
from enum import Enum
from typing import Any, Dict, List, Optional

from .. import PRODUCT_NAME, __version__
from ..i18n import DEFAULT_LANGUAGE, Translator
from ..messages import MESSAGES
from ..models import SCHEMA_VERSION, MailScanReport
from . import expiry
from .common import (
    CHAIN_NOTE_IDS,
    chain_note_text,
    class_name,
    dkim_error_text,
    nested_error_text,
    remediation_plan,
    system_error_text,
    target_error_text,
    unjudged_profiles,
    upper_first,
)
from .options import RenderOptions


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


def _plan(report: MailScanReport, options: RenderOptions) -> List[Dict[str, Any]]:
    """The remediation plan as JSON: the change, what it closes by severity, the services or
    domains it applies at -- the whole list, never collapsed, because a tool reading this
    wants every name -- and whether the comment shown speaks for all of them.

    Empty, never absent, when the run has no plan: a single service, or
    ``--no-config-suggestions``, which takes the section away in every other format.
    ``--summary-only`` does not: it shortens what a person reads on the screen, and a
    program reading the JSON asked for no shorter document.
    """
    if not options.include_config_snippet:
        return []
    return [
        {
            "kind": entry.kind,
            "change": entry.change,
            "comment": entry.comment,
            "caveat_target": entry.caveat_target,
            "caveat_varies": entry.caveat_varies,
            "closes": entry.closes,
            "worst_severity": entry.severity.value,
            "by_severity": entry.by_severity,
            "targets": list(entry.scopes),
        }
        for entry in remediation_plan(report)
    ]


def _expiring(report: MailScanReport, options: RenderOptions) -> List[Dict[str, Any]]:
    """The expiry calendar as JSON: what expires inside the window, nearest date first, with
    what has already expired at the head.

    ``days`` is **signed** -- days left, negative once the date has gone by -- so a consumer
    that only reads that one number still gets the whole story, and ``expired`` says it again
    as a flag for one that would rather not do arithmetic. ``expires_at`` is Unix time, for
    sorting and for date maths; ``expires_on`` is the same instant as a plain UTC date, for
    printing. The list is empty, never absent, when nothing falls inside the window: an
    absent key is a version problem to handle, an empty one is an answer.
    """
    return [
        {
            "kind": entry.kind,
            "what": entry.what,
            "domain": entry.domain,
            "service": entry.service,
            "host": entry.host,
            "port": entry.port,
            "protocol": entry.protocol,
            "expires_at": entry.expires_at,
            "expires_on": entry.date,
            "days": entry.days,
            "expired": entry.expired,
        }
        for entry in expiry.entries(report, options.expiry_window)
    ]


def _readable(body: Dict[str, Any], t: Translator) -> None:
    """Say in ``t``'s language the fields a person reads as prose (rule 54), keeping beside
    each the value a program compares, where the engine recorded one.

    * every ``error``, at any depth (rule 56): a target's, a service's and those of the parts
      of a scan (a protocol version, the certificate, its revocation, a DNS policy), each a
      sentence with a capital (rule 57) in the words every human format says it with (rule
      40); the engine's own text goes to ``error_detail``, which ``--reanalyse`` reads.
    * a finding's ``items_detail``: the engine's own text of items said in ``t``'s language (a
      lookup that got no answer), which ``--reanalyse`` reads; left out where it is ``items``.
    * ``policies.dkim_error``: the selector lookup that failed, its reason translated; the
      engine's own text goes to ``dkim_error_detail``.
    * ``classes[].label``: the class's name; ``key`` is its identifier.
    * ``signature_note``: the chain note as a sentence; ``signature_note_id`` names which one.
    """
    def errors(node: Any, said: Any) -> None:
        if isinstance(node, list):
            for value in node:
                errors(value, nested_error_text)
        elif isinstance(node, dict):
            if isinstance(node.get("error"), str) and node["error"]:
                node["error_detail"] = node["error"]
                node["error"] = upper_first(said(node["error"], t))
            if node.get("items_detail") in ([], node.get("items")):
                # a finding's items are the engine's words already: nothing to keep beside
                node.pop("items_detail", None)
            for key, value in node.items():
                if key != "endpoints":
                    errors(value, nested_error_text)
            for endpoint in node.get("endpoints") or []:
                errors(endpoint, system_error_text)

    for result in body.get("results", []):
        errors(result, target_error_text)
        policies = result.get("policies")
        if isinstance(policies, dict) and isinstance(policies.get("dkim_error"), str):
            # not an ``error`` of its own, but a reason a person reads all the same (R19-05)
            policies["dkim_error_detail"] = policies["dkim_error"]
            policies["dkim_error"] = dkim_error_text(policies["dkim_error"], t)
        for endpoint in result.get("endpoints", []):
            for cls in endpoint.get("classes", []):
                cls["label"] = upper_first(class_name(t, str(cls.get("key", ""))))
            chain = endpoint.get("certificate")
            if isinstance(chain, dict) and chain.get("signature_note"):
                note = chain["signature_note"]
                chain["signature_note_id"] = CHAIN_NOTE_IDS.get(note, "")
                chain["signature_note"] = upper_first(chain_note_text(t, note))


def render(report: MailScanReport, options: RenderOptions,
           t: Optional[Translator] = None) -> str:
    """The report as an indented JSON string.

    ``options`` shapes nothing but ``remediation_plan`` and ``expiring``: the rest of the
    document is the scan itself, the same bytes whatever a human report was asked to show.
    ``t`` words the texts the document adds of its own (English when not given).
    """
    tr = t if t is not None else Translator(DEFAULT_LANGUAGE, MESSAGES)
    body = to_jsonable(report)
    _readable(body, tr)
    payload: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "tool": {
            "name": PRODUCT_NAME,
            "version": __version__,
            "command_line": body.pop("command_line"),
        },
        "scan": {
            "finished_at": report.scanned_at,
            "duration_ms": body.pop("duration_ms"),
        },
    }
    payload.update(body)
    payload["remediation_plan"] = _plan(report, options)
    payload["expiring"] = _expiring(report, options)
    # The standards asked for that no target could be judged on, not assessed with why, in
    # the reader's language and marked as the CSV's row is (rules 22, 27 and 37): a list,
    # empty when there is none.
    why = tr("rep.detail.unverified", text=tr("cmp.unv.nothing_scanned"))
    payload["profiles_unassessed"] = [
        {"id": pid, "name": name, "status": "not-assessed", "detail": [why]}
        for pid, name in unjudged_profiles(report)]
    return json.dumps(payload, indent=2, ensure_ascii=False)
