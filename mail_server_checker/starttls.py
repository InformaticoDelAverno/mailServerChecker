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

__all__ = ["DEFAULT_TIMEOUT", "StartTlsError", "StartTlsResult", "read_line"]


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


def read_line(sock: socket.socket, buffer: bytearray) -> bytes:
    """Read one CRLF-terminated line, returning it without the terminator.

    ``buffer`` carries any bytes read past the line between calls; for a lock-step
    mail server waiting for the next command it stays empty, so nothing is left
    buffered when the socket is handed to the TLS engine.
    """
    while b"\r\n" not in buffer:
        chunk = sock.recv(4096)
        if not chunk:
            raise StartTlsError("connection closed during the dialogue")
        buffer += chunk
    line, _, _rest = bytes(buffer).partition(b"\r\n")
    del buffer[: len(line) + 2]
    return line
