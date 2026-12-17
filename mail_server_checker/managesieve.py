"""The ManageSieve side of the probe (RFC 5804): greet, capabilities, and open STARTTLS.

ManageSieve (port 4190) is how mail clients upload Sieve filters, and it authenticates
with the mailbox password -- so its TLS matters as much as IMAP's. A session begins in
the clear: the server sends its capabilities unprompted, one per line, as quoted
strings (``"IMPLEMENTATION" "Dovecot Pigeonhole"``, ``"SASL" "PLAIN LOGIN"``,
``"STARTTLS"``...), and ends the list with an ``OK`` response. If ``STARTTLS`` is among
them, the client sends ``STARTTLS`` and, after the server's ``OK``, begins TLS
(RFC 5804 2.2). :func:`negotiate_starttls` returns a socket positioned at the first
TLS byte, exactly like the SMTP, IMAP and POP3 negotiators.
"""

from __future__ import annotations

import re
import socket
from typing import List, Tuple

from . import budget
from .starttls import DEFAULT_TIMEOUT, StartTlsError, StartTlsResult, read_line

#: A ManageSieve quoted string (RFC 5804 4: "quoted" with \\ and \" escapes).
_QUOTED = re.compile(r'"((?:[^"\\]|\\.)*)"')

#: The longest capability list read before the ``OK`` (a real server sends about ten).
_MAX_CAPABILITY_LINES = 64


def _strings(line: str) -> List[str]:
    """The quoted strings on a line, unescaped."""
    return [re.sub(r"\\(.)", r"\1", match) for match in _QUOTED.findall(line)]


def _read_capabilities(sock: socket.socket, buffer: bytearray) -> Tuple[List[List[str]], str]:
    """The capability lines up to the response that ends them, and that response.

    Returns ``(capabilities, response)``: each capability as its quoted strings (name
    first), and the ``OK``/``NO``/``BYE`` line. A line that is neither is a protocol
    error, as is a list longer than any real server sends.
    """
    capabilities: List[List[str]] = []
    for _ in range(_MAX_CAPABILITY_LINES):
        line = read_line(sock, buffer).decode("latin1")
        if line[:1] == '"':
            capabilities.append(_strings(line))
        elif line.upper().startswith(("OK", "NO", "BYE")):
            return capabilities, line
        else:
            raise StartTlsError(f"unexpected ManageSieve line: {line!r}")
    raise StartTlsError("ManageSieve capability list too long")


def _summary(capabilities: List[List[str]], response: str) -> Tuple[str, Tuple[str, ...],
                                                                     Tuple[str, ...]]:
    """``(banner, capability names, SASL mechanisms)`` from a capability list."""
    names = tuple(entry[0].upper() for entry in capabilities if entry)
    implementation = next((entry[1] for entry in capabilities
                           if len(entry) > 1 and entry[0].upper() == "IMPLEMENTATION"), "")
    mechanisms = next((tuple(entry[1].upper().split()) for entry in capabilities
                       if len(entry) > 1 and entry[0].upper() == "SASL"), ())
    said = _strings(response)
    banner = " ".join(part for part in (implementation, said[0] if said else "") if part)
    return banner, names, mechanisms


def negotiate_starttls(
    host: str,
    port: int,
    timeout: float = DEFAULT_TIMEOUT,
) -> StartTlsResult:
    """Drive a ManageSieve session to the point where TLS begins.

    On success the result carries a live ``sock`` at the first TLS byte. A server that
    does not advertise STARTTLS sends the mailbox password in the clear.
    """
    try:
        sock = budget.connect((host, port), timeout)
    except OSError as exc:
        return StartTlsResult(sock=None, protocol="managesieve",
                              error=f"connection failed: {exc}")
    sock.settimeout(timeout)
    buffer = bytearray()
    banner = ""
    names: Tuple[str, ...] = ()
    mechanisms: Tuple[str, ...] = ()
    try:
        capabilities, response = _read_capabilities(sock, buffer)
        if not response.upper().startswith("OK"):
            sock.close()
            return StartTlsResult(sock=None, protocol="managesieve",
                                  error=f"unexpected ManageSieve greeting: {response!r}")
        banner, names, mechanisms = _summary(capabilities, response)
        if "STARTTLS" not in names:
            sock.close()
            return StartTlsResult(sock=None, protocol="managesieve", banner=banner,
                                  capabilities=names, auth_mechanisms=mechanisms,
                                  starttls_advertised=False)
        sock.sendall(b"STARTTLS\r\n")
        reply = read_line(sock, buffer).decode("latin1")
        if not reply.upper().startswith("OK"):
            sock.close()
            return StartTlsResult(sock=None, protocol="managesieve", banner=banner,
                                  capabilities=names, auth_mechanisms=mechanisms,
                                  starttls_advertised=True, starttls_accepted=False,
                                  error=f"STARTTLS refused: {reply.strip()}")
        if buffer:
            sock.close()
            return StartTlsResult(sock=None, protocol="managesieve", banner=banner,
                                  capabilities=names, auth_mechanisms=mechanisms,
                                  starttls_advertised=True, starttls_accepted=False,
                                  error="server sent data before TLS (pipelining across "
                                        "STARTTLS)")
    except (StartTlsError, OSError) as exc:
        sock.close()
        return StartTlsResult(sock=None, protocol="managesieve", banner=banner,
                              capabilities=names, auth_mechanisms=mechanisms,
                              starttls_advertised="STARTTLS" in names, error=str(exc))
    return StartTlsResult(sock=sock, protocol="managesieve", banner=banner,
                          capabilities=names, auth_mechanisms=mechanisms,
                          starttls_advertised=True, starttls_accepted=True)
