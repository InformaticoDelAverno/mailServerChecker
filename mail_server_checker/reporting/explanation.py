"""Rendering an ``--explain`` answer, in the same formats a report comes in.

An explanation is not a scan: it has no targets, no grades and no findings raised against
anything, so it cannot be poured into the report shapes. It has its own, and it is offered
in the three that can carry prose -- the terminal/text one a person reads, the JSON a tool
consumes, and a self-contained HTML page wearing the report's own stylesheet. The formats
whose shape is a scan's (``csv``, ``sarif``, ``openmetrics``) have no row for a definition,
so they come out as the text one rather than as an empty file pretending to be a report.

The quotations are the one thing here that is not said in the reader's language: they are
the standard's own sentence, and they are marked as quotations -- «...» in Spanish, “...”
in English, ``<q class="cita">`` in HTML -- exactly as the conformance section of a report
marks the rule text it takes from a profile.
"""

from __future__ import annotations

import json
import textwrap
from typing import Any, Dict, List, Sequence

from ..explain import Explanation
from ..i18n import Translator
from .html import _STYLE, _e

_WIDTH = 92


def _wrapped(text: str, indent: int) -> List[str]:
    """One paragraph wrapped to the report width, indented, never broken mid-word.

    A line that opens a list item (``- ...``) keeps its continuation under the text and not
    under the dash, so a list of standards stays a list when the names are long.
    """
    hanging = indent + 2 if text.startswith("- ") else indent
    return textwrap.wrap(
        text, width=_WIDTH - indent, initial_indent=" " * indent,
        subsequent_indent=" " * hanging, break_long_words=False, break_on_hyphens=False,
    )


#: The sections that are plain lists of lines, in the order they answer the question: what
#: it is, how it is judged and why, and who says so. The quotation closes the answer and is
#: not one of these: it is rendered as attribution plus quoted words, not as a line.
_SECTIONS = (
    ("exp.sec.what", "what"),
    ("exp.sec.judged", "judged"),
    ("exp.sec.who_says", "who_says"),
)


def _heading(explanation: Explanation, t: Translator) -> str:
    """The identifier, its human name and its class. An algorithm is its own name -- the
    heading says it once, not twice."""
    kind = t(f"exp.kind.{explanation.kind}")
    if explanation.name and explanation.name != explanation.identifier:
        return t("exp.heading", id=explanation.identifier, name=explanation.name, kind=kind)
    return t("exp.heading_plain", id=explanation.identifier, kind=kind)


def _text(explanations: Sequence[Explanation], t: Translator) -> str:
    lines: List[str] = []
    for explanation in explanations:
        if lines:
            lines.append("")
        lines.append(_heading(explanation, t))
        for key, attribute in _SECTIONS:
            body: List[str] = list(getattr(explanation, attribute))
            if not body and attribute == "who_says":
                body = [t("exp.none_say")]
            if not body:
                continue
            lines.append(f"  {t(key)}")
            for entry in body:
                lines.extend(_wrapped(entry, 4))
        if explanation.quotes:
            lines.append(f"  {t('exp.sec.quote')}")
            for quote in explanation.quotes:
                lines.extend(_wrapped(t("exp.quote.attribution", profile=quote.profile,
                                        location=quote.location, rule=quote.rule), 4))
                lines.extend(_wrapped(quote.text if quote.reading
                                      else t("exp.quote.text", text=quote.text), 6))
    return "\n".join(lines) + "\n"


def _json(explanations: Sequence[Explanation], t: Translator) -> str:
    """The same answer with English keys -- a stable contract -- and translated values."""
    payload: List[Dict[str, Any]] = [
        {
            "id": explanation.identifier,
            "kind": explanation.kind,
            "name": explanation.name,
            "what": list(explanation.what),
            "judged": list(explanation.judged),
            "who_says": list(explanation.who_says),
            "quotes": [
                {"profile": quote.profile, "rule": quote.rule,
                 "location": quote.location, "text": quote.text, "reading": quote.reading}
                for quote in explanation.quotes
            ],
        }
        for explanation in explanations
    ]
    return json.dumps({"language": t.language, "explanations": payload},
                      indent=2, ensure_ascii=False) + "\n"


def _bulleted(line: str) -> str:
    """One line without the dash the terminal answer opens a list item with: a ``<li>``
    already carries its own bullet, and a second one is not a style, it is a mistake."""
    return line[2:] if line.startswith("- ") else line


def _section_html(title: str, body: Sequence[str]) -> str:
    if not body:
        return ""
    items = "".join(f"<li>{_e(_bulleted(line))}</li>" for line in body)
    return f"<h3>{_e(title)}</h3><ul>{items}</ul>"


def _quote_html(explanation: Explanation, t: Translator) -> str:
    """Each quotation as its attribution and, under it, the standard's own words marked as
    the citation they are -- the same ``<q class="cita">`` the conformance section uses."""
    parts = []
    for quote in explanation.quotes:
        attribution = _bulleted(t("exp.quote.attribution", profile=quote.profile,
                                  location=quote.location, rule=quote.rule))
        words = (f'<span class="lectura">{_e(quote.text)}</span>' if quote.reading
                 else f'<q class="cita">{_e(quote.text)}</q>')
        parts.append(f'<p class="note">{_e(attribution)}<br>{words}</p>')
    return "".join(parts)


def _html(explanations: Sequence[Explanation], t: Translator) -> str:
    from .. import PRODUCT_NAME, __version__

    cards = []
    for explanation in explanations:
        quotes = _quote_html(explanation, t)
        kind = t(f"exp.kind.{explanation.kind}")
        named = (f" &mdash; {_e(explanation.name)}"
                 if explanation.name and explanation.name != explanation.identifier else "")
        cards.append(
            "<section>"
            f"<h2>{_e(explanation.identifier)}{named} "
            f'<span class="badge">{_e(kind)}</span></h2>'
            + _section_html(t("exp.sec.what"), explanation.what)
            + _section_html(t("exp.sec.judged"), explanation.judged)
            + _section_html(t("exp.sec.who_says"),
                            list(explanation.who_says) or [t("exp.none_say")])
            + (f"<h3>{_e(t('exp.sec.quote'))}</h3>{quotes}" if quotes else "")
            + "</section>"
        )
    return (
        "<!DOCTYPE html>\n"
        f'<html lang="{_e(t.language)}"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>{_e(t('exp.html.doc_title', tool=PRODUCT_NAME))}</title>"
        f"<style>{_STYLE}</style></head><body>"
        '<header class="page"><div class="wrap">'
        f"<h1>{_e(PRODUCT_NAME)} &mdash; {_e(t('exp.html.title'))}</h1>"
        "</div></header>"
        '<div class="wrap">' + "".join(cards)
        + "<footer>"
        + _e(t("rep.html.footer_generated_by", tool=PRODUCT_NAME, version=__version__))
        + "</footer></div></body></html>\n"
    )


def render(explanations: Sequence[Explanation], fmt: str, t: Translator) -> str:
    """Render the explanations in ``fmt``; anything with no shape for them comes out text."""
    if fmt == "json":
        return _json(explanations, t)
    if fmt == "html":
        return _html(explanations, t)
    return _text(explanations, t)
