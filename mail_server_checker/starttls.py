"""What the three mail protocols share when opening STARTTLS.

SMTP, IMAP and POP3 all begin a session in the clear, announce their capabilities,
and -- if they offer it -- upgrade to TLS in place with a STARTTLS command before
the TLS ClientHello. The protocol-specific dialogues live in ``smtp``, ``imap``
and ``pop3``; the pieces they have in common -- the result they return, a
line reader, and the default timeout -- live here so the scanner can drive all
three the same way and hand the upgraded socket to the ``tls`` engine unchanged.
"""

from __future__ import annotations

import socket
from dataclasses import dataclass
from typing import Optional, Tuple

from .tls.probe import DEFAULT_TIMEOUT

__all__ = [
    "DEFAULT_TIMEOUT", "MAX_LINE", "MAX_REPLY_LINES", "StartTlsError", "StartTlsResult",
    "read_line", "too_many_lines",
]


class StartTlsError(Exception):
    """A malformed reply or a closed connection during the plaintext dialogue."""


@dataclass
class StartTlsResult:
    """The outcome of driving a mail service to the start of TLS.

    ``sock`` is a live socket positioned at the first TLS byte when
    ``starttls_accepted`` is true -- the caller owns it and must close it. It is
    ``None`` in every other case (not offered, refused, or an error). A service
    that does not advertise STARTTLS is a cleartext-only mail path.
    """

    sock: Optional[socket.socket]
    protocol: str
    """``smtp``, ``imap`` or ``pop3``."""
    banner: str = ""
    """The greeting line the server sent, for the report."""
    capabilities: Tuple[str, ...] = ()
    """The advertised capability tokens, upper-cased (ESMTP keywords, IMAP atoms,
    POP3 CAPA tokens)."""
    auth_mechanisms: Tuple[str, ...] = ()
    """The SASL mechanisms the service advertises, upper-cased (from the SMTP ``AUTH`` line,
    the IMAP ``AUTH=`` atoms, or the POP3 ``SASL`` line)."""
    starttls_advertised: bool = False
    starttls_accepted: bool = False
    error: Optional[str] = None


#: The longest line the plaintext dialogue reads. RFC 5321 4.5.3.1.5 caps an SMTP reply line at
#: 512 octets; IMAP and POP3 capability lines run longer but nowhere near this. Without a cap, a
#: server that sends a line with no end (or an IMAP literal of 2 GB) filled the memory.
MAX_LINE = 8192

#: The most lines one reply may take (an SMTP multiline reply, the untagged lines before an
#: IMAP completion, a POP3 CAPA body): an EHLO answers with a dozen; "250-" without end used to
#: grow until MemoryError.
MAX_REPLY_LINES = 256


def read_line(sock: socket.socket, buffer: bytearray, limit: int = MAX_LINE) -> bytes:
    """Read one CRLF-terminated line, returning it without the terminator.

    ``buffer`` carries any bytes read past the line between calls; for a lock-step
    mail server waiting for the next command it stays empty, so nothing is left
    buffered when the socket is handed to the TLS engine. A line longer than ``limit``
    raises :class:`StartTlsError`; only the newly received bytes are searched for the
    terminator, so a long line costs linear time, not quadratic.
    """
    searched = 0
    while True:
        end = buffer.find(b"\r\n", searched)
        if end >= 0:
            break
        if len(buffer) > limit:
            raise StartTlsError(f"reply line longer than {limit} bytes")
        searched = max(len(buffer) - 1, 0)  # a CR may be the last byte so far
        chunk = sock.recv(4096)
        if not chunk:
            raise StartTlsError("connection closed during the dialogue")
        buffer += chunk
    if end > limit:
        raise StartTlsError(f"reply line longer than {limit} bytes")
    line = bytes(buffer[:end])
    del buffer[: end + 2]
    return line


def too_many_lines(count: int) -> None:
    """Raise :class:`StartTlsError` once a reply has taken more than :data:`MAX_REPLY_LINES`."""
    if count > MAX_REPLY_LINES:
        raise StartTlsError(f"reply longer than {MAX_REPLY_LINES} lines")
