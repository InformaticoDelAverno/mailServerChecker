"""The SMTP side of the probe: greet, EHLO, and open STARTTLS.

Before any TLS can be measured on an SMTP port that upgrades in place (25 relay,
587 submission), the session has to be driven through the plaintext part of the
protocol first: read the ``220`` greeting, send ``EHLO`` and read the ESMTP
capabilities, and -- if ``STARTTLS`` is among them -- send ``STARTTLS`` and read
its ``220`` before the TLS ClientHello. :func:`negotiate_starttls` does exactly
that and hands back a socket positioned at the first TLS byte, so the ported
``tls`` engine can take over unchanged.

Implicit-TLS ports (465, RFC 8314) are *not* handled here: there the TLS
handshake begins on the first byte, so the scanner probes them with the TLS
engine directly. This module is only the STARTTLS upgrade, and it speaks just
enough SMTP to reach it -- it never sends mail.
"""

from __future__ import annotations

import socket
from dataclasses import dataclass, field
from typing import List, Tuple

from . import budget
from .starttls import (
    DEFAULT_TIMEOUT,
    StartTlsError,
    StartTlsResult,
    read_line,
    too_many_lines,
)

CRLF = b"\r\n"

#: The identity announced in EHLO. It is deliberately recognisable and clearly
#: non-deliverable: the tool speaks SMTP to measure TLS, never to send mail.
DEFAULT_EHLO_NAME = "mail-server-checker.local"


@dataclass
class SmtpReply:
    """One SMTP reply (RFC 5321 4.2): a three-digit code and its text line(s)."""

    code: int
    lines: List[str] = field(default_factory=list)


def _read_reply(sock: socket.socket, buffer: bytearray) -> SmtpReply:
    """Read one full SMTP reply, following multiline continuations (RFC 5321 4.2).

    A line whose fourth character is ``-`` continues the reply; a space (or a
    short line) ends it.
    """
    lines: List[str] = []
    code = 0
    while True:
        text = read_line(sock, buffer).decode("latin1")
        # isdigit() alone is not enough: it is true for non-ASCII digits (e.g. the Latin-1
        # superscripts "\xb2\xb3\xb9") that int() then rejects with a ValueError -- which no caller
        # catches, so one hostile MX would abort the whole scan. Require three ASCII digits.
        if len(text) < 3 or not (text[:3].isascii() and text[:3].isdigit()):
            raise StartTlsError(f"malformed SMTP reply: {text!r}")
        code = int(text[:3])
        separator = text[3:4]
        lines.append(text[4:])
        if separator != "-":  # a space, or a bare three-digit line, ends the reply
            break
        too_many_lines(len(lines))
    return SmtpReply(code=code, lines=lines)


def _capability_keywords(reply: SmtpReply) -> Tuple[str, ...]:
    """The ESMTP keywords from a ``250`` EHLO reply (its first line is the greeting text)."""
    keywords: List[str] = []
    for line in reply.lines[1:]:  # line 0 is the greeting text, not a keyword
        parts = line.split(None, 1)
        if parts:
            keywords.append(parts[0].upper())
    return tuple(keywords)


def _auth_mechanisms(reply: SmtpReply) -> Tuple[str, ...]:
    """The SASL mechanisms from the EHLO ``AUTH`` line (``250-AUTH PLAIN LOGIN ...``) and the
    pre-RFC 4954 ``AUTH=`` one (``250-AUTH=LOGIN PLAIN``), which old clients read and some
    servers still send alone."""
    mechanisms: List[str] = []
    for line in reply.lines[1:]:
        parts = [part.upper() for part in line.split()]
        if parts and parts[0] == "AUTH":
            mechanisms.extend(parts[1:])
        elif parts and parts[0].startswith("AUTH="):
            mechanisms.extend(word for word in [parts[0][5:], *parts[1:]] if word)
    return tuple(dict.fromkeys(mechanisms))


def negotiate_starttls(
    host: str,
    port: int,
    ehlo_name: str = DEFAULT_EHLO_NAME,
    timeout: float = DEFAULT_TIMEOUT,
) -> StartTlsResult:
    """Drive an SMTP session to the point where TLS begins.

    On success the returned :class:`~.starttls.StartTlsResult` carries a live
    ``sock`` sitting at the first TLS byte, for the TLS engine to continue on. When
    the server does not advertise STARTTLS, or refuses it, the socket is closed and
    the result says so -- an SMTP server that offers no STARTTLS is a cleartext-only
    mail path.
    """
    try:
        sock = budget.connect((host, port), timeout)
    except (OSError, ValueError) as exc:
        return StartTlsResult(sock=None, protocol="smtp", error=f"connection failed: {exc}")
    sock.settimeout(timeout)
    buffer = bytearray()
    banner = ""
    capabilities: Tuple[str, ...] = ()
    mechanisms: Tuple[str, ...] = ()
    try:
        greeting = _read_reply(sock, buffer)
        if greeting.code != 220:
            sock.close()
            return StartTlsResult(
                sock=None, protocol="smtp", error=f"unexpected SMTP greeting: {greeting.code}"
            )
        banner = " ".join(greeting.lines).strip()

        sock.sendall(b"EHLO " + ehlo_name.encode("ascii") + CRLF)
        ehlo = _read_reply(sock, buffer)
        if ehlo.code == 250:
            capabilities = _capability_keywords(ehlo)
            mechanisms = _auth_mechanisms(ehlo)

        if "STARTTLS" not in capabilities:
            sock.close()
            return StartTlsResult(
                sock=None,
                protocol="smtp",
                banner=banner,
                capabilities=capabilities,
                starttls_advertised=False,
            )

        sock.sendall(b"STARTTLS" + CRLF)
        response = _read_reply(sock, buffer)
        if response.code != 220:
            sock.close()
            return StartTlsResult(
                sock=None,
                protocol="smtp",
                banner=banner,
                capabilities=capabilities,
                starttls_advertised=True,
                starttls_accepted=False,
                error=f"STARTTLS refused: {response.code}",
            )
        if buffer:
            # A conformant server stays silent until it receives the ClientHello;
            # bytes already here would be lost to the TLS engine reading the raw
            # socket, so treat a pre-TLS pipeline as an error rather than proceed.
            sock.close()
            return StartTlsResult(
                sock=None,
                protocol="smtp",
                banner=banner,
                capabilities=capabilities,
                starttls_advertised=True,
                starttls_accepted=False,
                error="server sent data before TLS (pipelining across STARTTLS)",
            )
    except (StartTlsError, OSError) as exc:
        sock.close()
        return StartTlsResult(
            sock=None,
            protocol="smtp",
            banner=banner,
            capabilities=capabilities,
            starttls_advertised="STARTTLS" in capabilities,
            error=str(exc),
        )

    return StartTlsResult(
        sock=sock,
        protocol="smtp",
        banner=banner,
        capabilities=capabilities,
        auth_mechanisms=mechanisms,
        starttls_advertised=True,
        starttls_accepted=True,
    )
