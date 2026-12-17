"""The POP3 side of the probe: greet, CAPA, and open STLS.

On a POP3 port that upgrades in place (110), TLS is reached by driving the
plaintext protocol first: read the ``+OK`` greeting, ask for ``CAPA`` and read
the capability list, and -- if ``STLS`` is among them (RFC 2595) -- send ``STLS``
and read its ``+OK`` before the TLS ClientHello. :func:`negotiate_starttls`
returns a socket positioned at the first TLS byte.

Implicit-TLS POP3 (995) is not handled here: the TLS handshake begins on the
first byte, so the scanner probes it with the TLS engine directly.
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


def _read_multiline(sock: socket.socket, buffer: bytearray) -> List[str]:
    """Read a POP3 multiline body: lines until a lone ``.``, undoing dot-stuffing."""
    lines: List[str] = []
    while True:
        line = read_line(sock, buffer).decode("latin1")
        if line == ".":
            return lines
        if line.startswith(".."):
            line = line[1:]  # RFC 1939 3: a leading '.' is doubled on the wire
        lines.append(line)
        too_many_lines(len(lines))


def _sasl_mechanisms(capa_lines: List[str]) -> Tuple[str, ...]:
    """The SASL mechanisms from the CAPA ``SASL <mechanism> ...`` line (RFC 5034)."""
    for line in capa_lines:
        parts = line.split()
        if parts and parts[0].upper() == "SASL":
            return tuple(mechanism.upper() for mechanism in parts[1:])
    return ()


def negotiate_starttls(
    host: str,
    port: int,
    timeout: float = DEFAULT_TIMEOUT,
) -> StartTlsResult:
    """Drive a POP3 session to the point where TLS begins.

    On success the returned :class:`~.starttls.StartTlsResult` carries a live
    ``sock`` at the first TLS byte. A POP3 server that does not advertise STLS is a
    cleartext-only mailbox path.
    """
    try:
        sock = budget.connect((host, port), timeout)
    except (OSError, ValueError) as exc:
        return StartTlsResult(sock=None, protocol="pop3", error=f"connection failed: {exc}")
    sock.settimeout(timeout)
    buffer = bytearray()
    banner = ""
    capabilities: Tuple[str, ...] = ()
    mechanisms: Tuple[str, ...] = ()
    try:
        greeting = read_line(sock, buffer).decode("latin1")
        if not greeting.startswith("+OK"):
            sock.close()
            return StartTlsResult(
                sock=None, protocol="pop3", error=f"unexpected POP3 greeting: {greeting!r}"
            )
        banner = greeting[3:].strip()

        sock.sendall(b"CAPA\r\n")
        status = read_line(sock, buffer).decode("latin1")
        if status.startswith("+OK"):
            capa_lines = _read_multiline(sock, buffer)
            capabilities = tuple(line.split()[0].upper() for line in capa_lines if line.split())
            mechanisms = _sasl_mechanisms(capa_lines)

        if "STLS" not in capabilities:
            sock.close()
            return StartTlsResult(
                sock=None,
                protocol="pop3",
                banner=banner,
                capabilities=capabilities,
                starttls_advertised=False,
            )

        sock.sendall(b"STLS\r\n")
        response = read_line(sock, buffer).decode("latin1")
        if not response.startswith("+OK"):
            sock.close()
            return StartTlsResult(
                sock=None,
                protocol="pop3",
                banner=banner,
                capabilities=capabilities,
                starttls_advertised=True,
                starttls_accepted=False,
                error=f"STLS refused: {response.strip()}",
            )
        if buffer:
            sock.close()
            return StartTlsResult(
                sock=None,
                protocol="pop3",
                banner=banner,
                capabilities=capabilities,
                starttls_advertised=True,
                starttls_accepted=False,
                error="server sent data before TLS (pipelining across STLS)",
            )
    except (StartTlsError, OSError) as exc:
        sock.close()
        return StartTlsResult(
            sock=None,
            protocol="pop3",
            banner=banner,
            capabilities=capabilities,
            starttls_advertised="STLS" in capabilities,
            error=str(exc),
        )

    return StartTlsResult(
        sock=sock,
        protocol="pop3",
        banner=banner,
        capabilities=capabilities,
        auth_mechanisms=mechanisms,
        starttls_advertised=True,
        starttls_accepted=True,
    )
