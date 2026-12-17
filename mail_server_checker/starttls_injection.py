"""Active probe for STARTTLS command injection (CVE-2011-1575 and the 2021 family).

RFC 3207 (SMTP), RFC 2595/8314 (IMAP/POP3): after the ``STARTTLS``/``STLS`` command a
server MUST discard any input buffered before the TLS handshake. A vulnerable server keeps
it and runs it *inside* the TLS session, so an on-path attacker can splice commands across
the STARTTLS boundary into the encrypted, authenticated channel -- the plaintext-injection
flaw. This probe sends a benign ``NOOP`` right after the STARTTLS command, completes the
handshake, and -- without issuing any command of its own -- watches for the server to answer
that injected command over TLS. It never sends mail and never reaches DATA: it observes how
the server handles its buffer, it does not exploit anything. Active (it opens a connection
and alters the dialogue), so it runs only behind ``--active``.
"""

from __future__ import annotations

import socket
from dataclasses import dataclass
from typing import Callable, Optional, Tuple

from . import budget
from .starttls import DEFAULT_TIMEOUT, StartTlsError, read_line, too_many_lines
from .tls.probe import CLIENT_CERTIFICATE_REQUIRED, Connect
from .tls.tls12 import DEFAULT_OFFER, Offer, exchange_over_tls12
from .tls.tls13 import exchange_over_tls13

CRLF = b"\r\n"
#: The EHLO name the probe announces; arbitrary, it never sends mail.
_EHLO_NAME = b"mail-server-checker.probe"

_Exchange = Callable[..., Tuple[Optional[str], bytes, Optional[str]]]


@dataclass
class InjectionResult:
    """The verdict of the STARTTLS-injection probe on one endpoint."""

    protocol: str
    vulnerable: bool = False
    detail: Optional[str] = None
    tested: bool = True
    """False when no TLS handshake completed: nothing was asked, which is never "not
    vulnerable" (R5-01)."""


def _read_final(sock: socket.socket, buffer: bytearray) -> None:
    """Read a reply, following ``NNN-`` continuation lines to the final ``NNN `` line."""
    count = 1
    while read_line(sock, buffer)[3:4] == b"-":
        count += 1
        too_many_lines(count)


def _greet_and_inject(sock: socket.socket, protocol: str, timeout: float) -> None:
    """Drive the plaintext dialogue up to STARTTLS, append a benign ``NOOP`` in the same
    write, read the go-ahead, and leave the socket where the ClientHello is expected. Raises
    :class:`~.starttls.StartTlsError` if the upgrade is not offered or is refused.
    """
    sock.settimeout(timeout)
    buffer = bytearray()
    if protocol == "smtp":
        _read_final(sock, buffer)  # greeting
        sock.sendall(b"EHLO " + _EHLO_NAME + CRLF)
        _read_final(sock, buffer)  # EHLO capabilities
        sock.sendall(b"STARTTLS" + CRLF + b"NOOP" + CRLF)
        line = read_line(sock, buffer)
        if line[:3] != b"220":
            raise StartTlsError(f"STARTTLS refused: {line.decode('latin1')}")
    elif protocol == "imap":
        read_line(sock, buffer)  # * OK greeting
        sock.sendall(b"a STARTTLS" + CRLF + b"b NOOP" + CRLF)
        line = read_line(sock, buffer)
        count = 1
        while line[:1] == b"*":  # skip any untagged status lines before the tagged reply
            count += 1
            too_many_lines(count)
            line = read_line(sock, buffer)
        if line[:4] != b"a OK":
            raise StartTlsError(f"STARTTLS refused: {line.decode('latin1')}")
    else:  # pop3
        read_line(sock, buffer)  # +OK greeting
        sock.sendall(b"STLS" + CRLF + b"NOOP" + CRLF)
        line = read_line(sock, buffer)
        if line[:3] != b"+OK":
            raise StartTlsError(f"STLS refused: {line.decode('latin1')}")


def _injecting_connector(opener: Connect, protocol: str) -> Connect:
    """A connector that opens a connection, runs the dialogue and injects the benign command,
    and hands back the upgraded-ready socket. Raises ``OSError`` on any failure, so the TLS
    engine turns it into an ordinary unreachable result rather than an exception."""

    def connect(address: Tuple[str, int], timeout: float) -> socket.socket:
        sock = opener(address, timeout)
        try:
            _greet_and_inject(sock, protocol, timeout)
        except (StartTlsError, OSError) as exc:
            sock.close()
            raise OSError(str(exc)) from exc
        return sock

    return connect


def _has_data(response: bytes) -> bool:
    return len(response) > 0


def check_starttls_injection(
    host: str, port: int, protocol: str,
    timeout: float = DEFAULT_TIMEOUT, opener: Optional[Connect] = None,
    offer: Offer = DEFAULT_OFFER,
) -> InjectionResult:
    """Probe one STARTTLS endpoint for command injection across the STARTTLS boundary.

    Completes the handshake over a connection where a benign ``NOOP`` was injected before
    it, then reads without sending a command of its own: any application data the server
    volunteers is its answer to the injected command, so it did not discard the pre-TLS
    buffer -- vulnerable. Tries TLS 1.3, then TLS 1.0-1.2 with ``offer`` (what the server
    accepts); a completed handshake gives a verdict either way, and if neither completes the
    probe is not tested -- said, never "not vulnerable" (R5-01).
    """
    connector = _injecting_connector(opener or budget.connect, protocol)
    attempts: Tuple[Tuple[_Exchange, dict], ...] = (
        (exchange_over_tls13, {}), (exchange_over_tls12, {"offer": offer}))
    required = False
    for exchange, extra in attempts:
        _alpn, response, error = exchange(
            host, port, b"", host, timeout, [], _has_data, connect=connector, **extra)
        required = required or error == CLIENT_CERTIFICATE_REQUIRED
        if error is None:
            if response:
                return InjectionResult(protocol, vulnerable=True,
                    detail="the server executed a command injected before the TLS handshake, "
                           "inside the TLS session")
            return InjectionResult(protocol, vulnerable=False)
    return InjectionResult(protocol, vulnerable=False, tested=False, detail=(
        CLIENT_CERTIFICATE_REQUIRED if required
        else "could not complete a TLS handshake to test STARTTLS injection"))
