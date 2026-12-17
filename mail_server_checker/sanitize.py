"""The one place text from a scanned server is made safe to print.

A banner, a certificate subject, an MX name, an SPF or DMARC record: the server's owner writes
them, and the tool prints them. Raw, they could carry

- **terminal escapes**: ESC sequences (C0) and their 8-bit forms (C1 -- U+009B is CSI, which a
  UTF-8 terminal obeys like ``ESC [``) that clear the screen, recolour or hide a FAIL line;
- **line breaks**: a ``\\n`` inside a field starts a line the attacker writes from its first
  column -- a fake ``Grade: A+``, a fake table row, a clean line for a model reading the
  report (MCP);
- **bidirectional overrides** (U+202A-202E, U+2066-2069): text that displays in another order
  than it reads, so the reader sees a different name than the one there.

:func:`text` turns every such character into a visible escape (``\\x1b``, ``\\u202e``),
keeping everything else -- accents, other scripts -- as it is. It is applied to each FIELD,
never to a line the renderer composed, so only the renderer's own line breaks are breaks.
:func:`markdown_cell` adds the escaping a Markdown table cell needs, and
:func:`spreadsheet_cell` the neutralisation of a value a spreadsheet would run as a formula.
"""

from __future__ import annotations

__all__ = ["markdown_cell", "spreadsheet_cell", "text"]

#: Characters that reorder how text is displayed (Unicode bidi embeddings, overrides and
#: isolates), and the line and paragraph separators of Unicode.
_INVISIBLE = frozenset(range(0x202A, 0x202F)) | frozenset(range(0x2066, 0x206A)) | {
    0x2028, 0x2029, 0x200E, 0x200F, 0x061C,
}


def _escape(ch: str) -> str:
    code = ord(ch)
    return f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}"


def _unsafe(ch: str) -> bool:
    code = ord(ch)
    return code < 0x20 or 0x7F <= code <= 0x9F or code in _INVISIBLE


def text(value: str, keep_newlines: bool = False) -> str:
    """``value`` with every control, C1, bidi and line-separator character escaped (``\\n``
    too, unless ``keep_newlines``: only for text the tool itself wrote across lines)."""
    return "".join(
        ch if not _unsafe(ch) or (keep_newlines and ch == "\n") else _escape(ch)
        for ch in value
    )


#: What a Markdown table cell has to escape to stay one cell of plain text: the cell
#: separator, emphasis and code marks, links and images, and the start of raw HTML.
_MARKDOWN = {ch: f"\\{ch}" for ch in "\\|`*_[]<>#!~"}
_MARKDOWN["&"] = "&amp;"


def markdown_cell(value: str) -> str:
    """``value`` as the text of one Markdown table cell: :func:`text`, then every character
    Markdown or the HTML inside it would read as markup escaped -- a ``<img onerror=...>`` or
    a ``[link](javascript:...)`` from a DNS name stays literal in any viewer."""
    return "".join(_MARKDOWN.get(ch, ch) for ch in text(value))


#: The first characters a spreadsheet reads as the start of a formula (OWASP CSV injection).
_FORMULA_START = ("=", "+", "-", "@", "\t", "\r")


def spreadsheet_cell(value: str) -> str:
    """``value`` safe for a CSV a spreadsheet will open: a leading formula character is
    neutralised with a quote, and then :func:`text` -- keeping line breaks, which a quoted
    CSV cell holds as data (a remediation of several lines)."""
    if value.startswith(_FORMULA_START):
        value = "'" + value
    return text(value, keep_newlines=True)
