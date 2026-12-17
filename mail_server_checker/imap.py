"""The IMAP side of the probe: greet, CAPABILITY, and open STARTTLS.

On an IMAP port that upgrades in place (143), TLS is reached by driving the
plaintext protocol first: read the untagged ``* OK`` greeting, ask for
``CAPABILITY`` and read the atoms, and -- if ``STARTTLS`` is among them (RFC 2595)
-- send ``STARTTLS`` and read its tagged ``OK`` before the TLS ClientHello.
:func:`negotiate_starttls` returns a socket positioned at the first TLS byte.

Implicit-TLS IMAP (993) is not handled here: the TLS handshake begins on the
first byte, so the scanner probes it with the TLS engine directly. IMAP commands
are tagged; this module uses fixed tags and reads until the matching completion.
"""

from __future__ import annotations

import socket
from typing import List, Tuple

from . import budget
from .starttls import (
    DEFAULT_TIMEOUT,
    StartTlsError,
    StartTlsResult,
    read_line,
    too_many_lines,
)


def _read_tagged(sock: socket.socket, buffer: bytearray, tag: str) -> Tuple[str, List[str]]:
    """Read an IMAP response up to the completion for ``tag``.

    Returns ``(status, untagged)`` where ``status`` is ``OK``/``NO``/``BAD`` from
    the tagged line and ``untagged`` are the ``*``-prefixed data lines (with the
    ``* `` stripped) seen along the way.
    """
    untagged: List[str] = []
    prefix = tag + " "
    while True:
        line = read_line(sock, buffer).decode("latin1")
        if line.startswith("* "):
            untagged.append(line[2:])
            too_many_lines(len(untagged))
        elif line.startswith(prefix):
            rest = line[len(prefix) :].split(None, 1)
            return (rest[0].upper() if rest else ""), untagged
        else:
            raise StartTlsError(f"unexpected IMAP response line: {line!r}")


def _capabilities_from(untagged: List[str]) -> Tuple[str, ...]:
    """The capability atoms from an untagged ``CAPABILITY`` line, upper-cased."""
    for line in untagged:
        if line.upper().startswith("CAPABILITY"):
            return tuple(token.upper() for token in line.split()[1:])
    return ()


def _auth_mechanisms(capabilities: Tuple[str, ...]) -> Tuple[str, ...]:
    """The SASL mechanisms from the IMAP ``AUTH=<mechanism>`` capability atoms."""
    return tuple(cap[len("AUTH="):] for cap in capabilities if cap.startswith("AUTH="))


def negotiate_starttls(
    host: str,
    port: int,
    timeout: float = DEFAULT_TIMEOUT,
) -> StartTlsResult:
    """Drive an IMAP session to the point where TLS begins.

    On success the returned :class:`~.starttls.StartTlsResult` carries a live
    ``sock`` at the first TLS byte. An IMAP server that does not advertise
    STARTTLS is a cleartext-only mailbox path.
    """
    try:
        sock = budget.connect((host, port), timeout)
    except (OSError, ValueError) as exc:
        return StartTlsResult(sock=None, protocol="imap", error=f"connection failed: {exc}")
    sock.settimeout(timeout)
    buffer = bytearray()
    banner = ""
    capabilities: Tuple[str, ...] = ()
    try:
        greeting = read_line(sock, buffer).decode("latin1")
        if not (greeting.startswith("* OK") or greeting.startswith("* PREAUTH")):
            sock.close()
            return StartTlsResult(
                sock=None, protocol="imap", error=f"unexpected IMAP greeting: {greeting!r}"
            )
        banner = greeting[2:].strip()

        sock.sendall(b"A001 CAPABILITY\r\n")
        status, untagged = _read_tagged(sock, buffer, "A001")
        if status == "OK":
            capabilities = _capabilities_from(untagged)

        if "STARTTLS" not in capabilities:
            sock.close()
            return StartTlsResult(
                sock=None,
                protocol="imap",
                banner=banner,
                capabilities=capabilities,
                starttls_advertised=False,
            )

        sock.sendall(b"A002 STARTTLS\r\n")
        status, _untagged = _read_tagged(sock, buffer, "A002")
        if status != "OK":
            sock.close()
            return StartTlsResult(
                sock=None,
                protocol="imap",
                banner=banner,
                capabilities=capabilities,
                starttls_advertised=True,
                starttls_accepted=False,
                error=f"STARTTLS refused: {status}",
            )
        if buffer:
            sock.close()
            return StartTlsResult(
                sock=None,
                protocol="imap",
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
            protocol="imap",
            banner=banner,
            capabilities=capabilities,
            starttls_advertised="STARTTLS" in capabilities,
            error=str(exc),
        )

    return StartTlsResult(
        sock=sock,
        protocol="imap",
        banner=banner,
        capabilities=capabilities,
        auth_mechanisms=_auth_mechanisms(capabilities),
        starttls_advertised=True,
        starttls_accepted=True,
    )
