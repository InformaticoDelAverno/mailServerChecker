"""Whether a DNS name is one the tool may query or connect to.

Most of the names a mail scan uses come from DNS answers the owner of the scanned domain
writes: the MX exchangers, the RFC 6186 SRV targets, the nameservers of a referral, the
domains a DMARC ``rua`` names. A DNS label is any 0 to 63 octets on the wire, so such a name
can carry a dot inside a label, a byte the IDNA codec refuses, a control character or 300
octets -- and every one of those used to reach ``getaddrinfo`` or the query encoder and end
the run with a ``UnicodeError``. This is the single check those names pass before they are
used: a host name of ASCII letters, digits, hyphens and underscores (``_25._tcp`` owners and
the odd real-world exchanger carry one), 1 to 63 octets a label and at most 253 in all
(RFC 1035 2.3.1/2.3.4, RFC 2181 11). A name that fails is reported as the target's error,
never contacted.
"""

from __future__ import annotations

import re
from typing import Optional

__all__ = ["encode_labels", "hostname_problem"]

_LABEL = re.compile(r"[A-Za-z0-9_-]{1,63}")
_MAX_NAME = 253  # RFC 1035 2.3.4: 255 octets on the wire, so 253 characters written out


def hostname_problem(name: str) -> Optional[str]:
    """Why ``name`` is not a usable host name, or None when it is (a final dot is allowed)."""
    text = name[:-1] if name.endswith(".") else name
    if not text:
        return "empty name"
    if len(text) > _MAX_NAME:
        return "name longer than 253 characters"
    for label in text.split("."):
        if not _LABEL.fullmatch(label):
            return f"invalid label {label!r}"
    return None


def encode_labels(name: str) -> bytes:
    """``name`` as wire-format labels ending in the root (RFC 1035 3.1), checked first.

    Raises ``ValueError`` naming the problem instead of encoding a label the wire cannot
    carry: a 64-octet "label" would set the pointer bits of its length byte, and a non-ASCII
    one used to raise ``UnicodeEncodeError`` past every caller."""
    problem = hostname_problem(name) if name not in ("", ".") else None
    if problem is not None:
        raise ValueError(f"invalid DNS name {name!r}: {problem}")
    return b"".join(
        bytes([len(label)]) + label.encode("ascii") for label in name.split(".") if label
    ) + b"\x00"
