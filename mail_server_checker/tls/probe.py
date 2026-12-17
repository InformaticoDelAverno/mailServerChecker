"""The network layer: send a ClientHello, read the first thing the server says.

One probe is one TCP connection. It writes the ClientHello it is given and
reads records until it has a whole ServerHello or an alert, then stops -- it
never speaks again, so it never authenticates and never completes a handshake.
Every network and parsing failure is turned into a :class:`ProbeResult` with an
``error`` rather than an exception, so a scan of thousands of endpoints is not
ended by one that misbehaves.
"""

from __future__ import annotations

import socket
from dataclasses import dataclass
from typing import Callable, List, Optional, Tuple

from .. import budget
from .constants import (
    CONTENT_TYPE_ALERT,
    CONTENT_TYPE_HANDSHAKE,
    HANDSHAKE_TYPE_SERVER_HELLO,
)
from .messages import ServerHello, parse_alert, parse_server_hello, read_handshake
from .wire import Reader, TlsError

DEFAULT_TIMEOUT = 6.0

#: What one handshake read may take before it gives up on the server, in the line of what
#: OpenSSL and BoringSSL accept: a handful of warning alerts, a few hundred records and a
#: quarter of a MiB of handshake (a long certificate chain is well under). A server that sends
#: warnings, empty records or HelloRequests without end held the probe for ever.
MAX_WARNING_ALERTS = 4
MAX_HANDSHAKE_RECORDS = 256
MAX_HANDSHAKE_BYTES = 256 * 1024

_ALERT_LEVEL_FATAL = 2  # AlertLevel.fatal (RFC 5246 7.2); level 1 is warning
_ALERT_CLOSE_NOTIFY = 0  # AlertDescription.close_notify: a warning that still ends the connection

#: How a probe opens its TCP connection: ``(address, timeout) -> socket``, the
#: shape of ``socket.create_connection``. The default connects directly, for a
#: port that speaks TLS from the first byte. A caller can pass its own to reach
#: TLS a different way -- the mail scanner passes one that drives the SMTP/IMAP/
#: POP3 STARTTLS dialogue first and returns the upgraded socket, so the same
#: enumeration runs unchanged over an in-place upgrade.
Connect = Callable[[Tuple[str, int], float], socket.socket]


@dataclass
class ProbeResult:
    """What one ClientHello drew out of the server."""

    server_hello: Optional[ServerHello] = None
    alert: Optional[Tuple[int, int]] = None
    error: Optional[str] = None
    failure: str = ""
    """With an ``error``, what kind of failure it was: ``connect`` (the connection could not
    be opened), ``transient`` (a timeout, a cut in the middle of a record), ``reset`` (the
    connection reset: a cut, unless it came before any byte in a probe a server may refuse
    that way, see :func:`budget.resets_may_refuse`), ``closed`` (the connection closed in order
    before a single byte --
    some TLS stacks refuse that way, so after a retry the control question decides), ``busy``
    (a 421 on an implicit-TLS port) or "" (an answer of the server that is not TLS: a
    malformed or unexpected record)."""

    @property
    def accepted(self) -> bool:
        """The server answered with a ServerHello (or HelloRetryRequest)."""
        return self.server_hello is not None


#: The most a reply to one request may weigh, in bytes the server sent: the largest thing asked
#: over TLS is an MTA-STS policy, at most 64 KiB (RFC 8461 3.3). Checked before each record is
#: decrypted, so an endless reply costs this much work, not what the server chooses (R6-06).
MAX_RESPONSE_BYTES = 64 * 1024 + 16 * 1024
#: The error a reply past :data:`MAX_RESPONSE_BYTES` ends with: the server's answer, cut.
RESPONSE_TOO_LONG = "the response exceeded the size a reply may have"


#: The error of a probe whose empty client certificate the server refused: it requires one,
#: which the tool does not have (R9-03, R10-01, R10-04).
CLIENT_CERTIFICATE_REQUIRED = "the server requires a client certificate"


def _recv_exact(sock: socket.socket, count: int) -> Optional[bytes]:
    """Read exactly ``count`` bytes, or ``None`` if the peer stops first (a timeout is noted
    as a failure of the network: see :func:`budget.note_lost`)."""
    chunks: List[bytes] = []
    remaining = count
    while remaining > 0:
        try:
            chunk = sock.recv(remaining)
        except socket.timeout:
            budget.note_lost()
            return None
        if not chunk:
            return None
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _read_exact(sock: socket.socket, count: int) -> Tuple[Optional[bytes], bool]:
    """``(bytes, False)``, or ``(None, timed_out)`` when the peer stops first."""
    chunks: List[bytes] = []
    remaining = count
    while remaining > 0:
        try:
            chunk = sock.recv(remaining)
        except socket.timeout:
            return None, True
        if not chunk:
            return None, False
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks), False


def _read_response(sock: socket.socket) -> ProbeResult:
    """Read records until a ServerHello or alert is in hand."""
    handshake = b""
    warnings = records = 0
    while True:
        records += 1
        if records > MAX_HANDSHAKE_RECORDS:
            return ProbeResult(error="too many TLS records without a ServerHello")
        header, timed_out = _read_exact(sock, 5)
        if header is None:
            if timed_out:
                return ProbeResult(error="no answer from the server in time", failure="transient")
            if records == 1:
                return ProbeResult(error="server closed the connection without responding",
                                   failure="closed")
            return ProbeResult(error="server closed the connection mid-handshake",
                               failure="transient")
        if header[:3] == b"421" and not handshake:
            return ProbeResult(error=_BUSY, failure="busy")
        content_type = header[0]
        length = int.from_bytes(header[3:5], "big")
        fragment, _timed_out = _read_exact(sock, length) if length else (b"", False)
        if fragment is None:
            return ProbeResult(error="truncated TLS record", failure="transient")
        if content_type == CONTENT_TYPE_ALERT:
            try:
                level, description = parse_alert(fragment)
            except TlsError as exc:
                return ProbeResult(error=f"malformed alert: {exc}")
            # A warning-level alert does not end the handshake (RFC 5246 7.2 / RFC 8446 6.1): a
            # server that does not recognise the SNI may send a warning unrecognized_name(112) and
            # then proceed with the ServerHello. Treating that as terminal blanked the whole probe,
            # so the endpoint's real (possibly weak) TLS went unseen and graded UNKNOWN, slipping
            # past --fail-on-insecure. Only a fatal alert or close_notify actually stops the server.
            if level == _ALERT_LEVEL_FATAL or description == _ALERT_CLOSE_NOTIFY:
                return ProbeResult(alert=(level, description))
            warnings += 1
            if warnings > MAX_WARNING_ALERTS:
                return ProbeResult(error="too many TLS warning alerts")
            continue

        if content_type != CONTENT_TYPE_HANDSHAKE:
            return ProbeResult(error=f"unexpected TLS record type {content_type}")

        handshake += fragment
        if len(handshake) > MAX_HANDSHAKE_BYTES:
            return ProbeResult(error="ServerHello larger than any server sends")
        try:
            message_type, body = read_handshake(Reader(handshake))
        except TlsError:
            continue  # the ServerHello spans more records; read another
        if message_type != HANDSHAKE_TYPE_SERVER_HELLO:
            return ProbeResult(error=f"unexpected handshake message {message_type}")
        try:
            return ProbeResult(server_hello=parse_server_hello(body))
        except TlsError as exc:
            return ProbeResult(error=f"malformed ServerHello: {exc}")


@budget.probe
def send_client_hello(
    host: str,
    port: int,
    client_hello: bytes,
    timeout: float = DEFAULT_TIMEOUT,
    connect: Optional[Connect] = None,
    resets_refuse: bool = False,
) -> ProbeResult:
    """Connect, send ``client_hello`` and return the classified response.

    ``connect`` opens the connection; it defaults to a direct TCP connection.
    Passing one that first drives a STARTTLS upgrade lets the same probe reach a
    server that speaks TLS only after an in-place upgrade.

    A failure of the network is never an answer (see :mod:`..budget`): a connection that
    could not be opened, a 421, a timeout or a cut is noted, and the probe is run again; a
    connection closed before any byte is noted as a close, which the control question may
    still show to be the server's refusal. The first hello a service accepts becomes that
    question. What still fails is recorded as not measured.
    """
    opener: Connect = connect if connect is not None else budget.connect
    if resets_refuse:  # a version or cipher-suite hello: see budget.resets_may_refuse
        budget.resets_may_refuse()
    result = _attempt(opener, host, port, client_hello, timeout)
    if result.server_hello is not None or result.alert is not None:
        budget.mark_answered()
        if result.server_hello is not None:
            budget.set_control(
                lambda: _attempt(opener, host, port, client_hello, timeout).accepted)
        return result
    if result.failure == "closed":
        budget.note_failure(budget.CLOSED)
    elif result.failure and result.failure != "reset":  # a reset: the layer noted its kind
        budget.note_failure()
    return result


#: What a server at its connection limit sends on an implicit-TLS port: the plaintext 421 its
#: SMTP greeting would carry (Exim with tls_on_connect_ports answers the excess this way, before
#: any TLS), which reads as a broken TLS record. It is a failure of the network, not an answer.
_BUSY = "server busy: answered 421 instead of TLS"


def _attempt(
    opener: Connect, host: str, port: int, client_hello: bytes, timeout: float,
) -> ProbeResult:
    """One connection and ClientHello, classified (see :attr:`ProbeResult.failure`)."""
    try:
        sock = budget.open_connection(opener, (host, port), timeout)
    except OSError as exc:
        return ProbeResult(error=f"connection failed: {exc}", failure="connect")
    try:
        sock.settimeout(timeout)
        sock.sendall(client_hello)
        return _read_response(sock)
    except OSError as exc:
        # a reset is noted by the layer, with whether it came before any byte (see
        # :mod:`..budget`); a write that failed or a deadline is a failure of the network
        reset = isinstance(exc, (ConnectionResetError, BrokenPipeError))
        return ProbeResult(error=f"network error: {exc}",
                           failure="reset" if reset else "transient")
    finally:
        sock.close()
