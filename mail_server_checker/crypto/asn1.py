"""A small, strict DER reader for X.509 certificates.

DER is tag-length-value all the way down. This parses one TLV into a tree of
:class:`Node`, refusing anything a certificate has no business containing --
indefinite lengths, multi-byte tags, a length that runs off the end -- because
the bytes come from whatever the server chose to send.
"""

from __future__ import annotations

from typing import List, Optional, Tuple

TAG_UTC_TIME = 0x17

#: Tag class of a context-specific tag (the ``[n]`` in an ASN.1 module).
CLASS_CONTEXT = 2


class Asn1Error(Exception):
    """A DER structure could not be parsed."""


#: The deepest nesting a DER document may have. An X.509 certificate nests about ten levels,
#: a CRL fewer; a hostile one of thousands of nested SEQUENCEs ended in a RecursionError past
#: every caller.
MAX_DEPTH = 64


class Node:
    """One tag-length-value node, with its children when it is constructed.

    ``content`` and ``raw`` are cut from the parsed buffer only when asked for: a nested
    document no longer copies every level's bytes (with each level holding all of its
    children's), which made the parse cost the size times the depth."""

    __slots__ = (
        "_body",
        "_content",
        "_data",
        "_end",
        "_raw",
        "_start",
        "children",
        "constructed",
        "tag",
        "tag_class",
        "tag_number",
    )

    def __init__(self, tag: int, constructed: bool, tag_class: int, tag_number: int,
                 content: bytes = b"", raw: bytes = b"",
                 children: Optional[List[Node]] = None) -> None:
        self.tag = tag
        self.constructed = constructed
        self.tag_class = tag_class
        self.tag_number = tag_number
        self.children: List[Node] = children if children is not None else []
        self._data = b""
        self._start = self._body = self._end = 0
        self._content: Optional[bytes] = content
        self._raw: Optional[bytes] = raw

    @classmethod
    def _slice(cls, data: bytes, tag: int, start: int, body: int, end: int,
               children: List[Node]) -> Node:
        node = cls(tag, bool(tag & 0x20), tag >> 6, tag & 0x1F, children=children)
        node._data, node._start, node._body, node._end = data, start, body, end
        node._content = node._raw = None
        return node

    @property
    def content(self) -> bytes:
        """The value octets."""
        if self._content is None:
            self._content = self._data[self._body:self._end]
        return self._content

    @property
    def raw(self) -> bytes:
        """The whole tag-length-value slice: what a signature is computed over."""
        if self._raw is None:
            self._raw = self._data[self._start:self._end]
        return self._raw

    def integer(self) -> int:
        """The value of an INTEGER node, taken as non-negative (serials, moduli)."""
        return int.from_bytes(self.content, "big")


def parse(data: bytes) -> Node:
    """Parse the first TLV in ``data`` and return it."""
    node, _end = _parse_tlv(data, 0, 0)
    return node


def _read_length(data: bytes, pos: int) -> Tuple[int, int]:
    if pos >= len(data):
        raise Asn1Error("truncated: no length byte")
    first = data[pos]
    pos += 1
    if first < 0x80:
        return first, pos
    count = first & 0x7F
    if count == 0:
        raise Asn1Error("indefinite lengths are not allowed in DER")
    if pos + count > len(data):
        raise Asn1Error("truncated: long-form length runs off the end")
    return int.from_bytes(data[pos : pos + count], "big"), pos + count


def _parse_tlv(data: bytes, pos: int, depth: int) -> Tuple[Node, int]:
    if depth > MAX_DEPTH:
        raise Asn1Error(f"nested deeper than {MAX_DEPTH} levels")
    if pos >= len(data):
        raise Asn1Error("truncated: no tag byte")
    start = pos
    tag = data[pos]
    pos += 1
    if tag & 0x1F == 0x1F:
        raise Asn1Error("multi-byte tags are not supported")
    length, pos = _read_length(data, pos)
    end = pos + length
    if end > len(data):
        raise Asn1Error("truncated: content runs off the end")

    children: List[Node] = []
    if tag & 0x20:  # constructed
        child_pos = pos
        while child_pos < end:
            child, child_pos = _parse_tlv(data, child_pos, depth + 1)
            children.append(child)
        if child_pos != end:
            raise Asn1Error("a child runs past the end of its parent")
    return Node._slice(data, tag, start, pos, end, children), end


def decode_oid(content: bytes) -> str:
    """Decode an OID's content octets into dotted-decimal form."""
    if not content:
        raise Asn1Error("empty OID")
    first = content[0]
    arcs = [str(first // 40), str(first % 40)]
    value = 0
    for byte in content[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            arcs.append(str(value))
            value = 0
    return ".".join(arcs)
