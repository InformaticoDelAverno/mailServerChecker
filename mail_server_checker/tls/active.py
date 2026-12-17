"""Active probes: checks that send crafted, potentially disruptive traffic.

These are not passive observation -- they poke the server with malformed input to
see how it reacts, so they run only behind ``--active`` and against a server you
are authorised to test: Heartbleed (CVE-2014-0160), which needs no completed
handshake -- the malformed heartbeat is sent in the clear, right after the server's
opening record, and a vulnerable server answers with a chunk of its own memory -- and
CCS injection (CVE-2014-0224).

Each offers what the server accepts (:class:`tls12.Offer`, built from what the scan
measured): a fixed offer the server refuses would read as "not vulnerable" when the
probe never ran. ``tested`` says whether the server took the probe's hello at all; a
probe that was not tested is never "not vulnerable" (R5-01).
"""

from __future__ import annotations

import socket
from dataclasses import dataclass
from typing import Optional

from .. import budget
from .constants import (
    CONTENT_TYPE_ALERT,
    CONTENT_TYPE_CHANGE_CIPHER_SPEC,
    CONTENT_TYPE_HANDSHAKE,
    CONTENT_TYPE_HEARTBEAT,
)
from .probe import DEFAULT_TIMEOUT, Connect, _recv_exact
from .tls12 import DEFAULT_OFFER, Offer, _client_hello, _read_flight

#: heartbeat_request(1), payload_length 0x4000, and no actual payload: a server
#: that honours the length leaks up to 16 KiB of its memory.
_MALFORMED_HEARTBEAT = b"\x00\x03\x01\x40\x00"
#: A ChangeCipherSpec sent too early -- before the ClientKeyExchange.
_EARLY_CHANGE_CIPHER_SPEC = b"\x00\x01\x01"


def _record(content_type: int, offer: Offer, rest: bytes) -> bytes:
    """A plaintext record in the version the offer asks for (length and body in ``rest``)."""
    return bytes([content_type]) + offer.version.code.to_bytes(2, "big") + rest


@dataclass
class HeartbleedResult:
    """The outcome of the Heartbleed probe."""

    vulnerable: bool = False
    detail: str = ""
    tested: bool = True  # False: the server did not take the probe's hello, nothing was asked


#: The alerts of a record that did not decrypt: bad_record_mac (20), decryption_failed (21).
_DECRYPT_ALERTS = (20, 21)
#: A plaintext Finished-sized handshake record sent after a silence: a server that took the
#: early ChangeCipherSpec now reads with keys from an empty secret, and cannot decrypt it.
_PLAINTEXT_AFTER_CCS = b"\x00\x10" + b"\x14\x00\x00\x0c" + b"\x00" * 12


def _after_silence(sock: socket.socket, offer: Offer) -> CcsInjectionResult:
    """The server neither refused the early ChangeCipherSpec nor closed. A vulnerable stack
    (CVE-2014-0224) now reads records with keys derived from an empty secret, so a plaintext
    record it is sent fails to decrypt (bad_record_mac); a patched one that was only waiting
    for the rest of the flight refuses it as out of order, or closes. Silence again is no
    verdict: not tested, never "vulnerable" on silence alone (R6, a stack that waits)."""
    sock.sendall(_record(CONTENT_TYPE_HANDSHAKE, offer, _PLAINTEXT_AFTER_CCS))
    try:
        with budget.answers_in_silence():
            reply = sock.recv(7)  # an alert record is 7 bytes
    except (TimeoutError, socket.timeout) as exc:
        # Silence again, or the tool's own time limit (a cut, already noted by the budget):
        # either way no verdict.
        cut = isinstance(exc, budget.TimeLimitError)
        return CcsInjectionResult(
            detail=("not measured: the time limit was reached" if cut
                    else "the server held the connection open twice: no verdict"),
            tested=False)
    if len(reply) == 7 and reply[0] == CONTENT_TYPE_ALERT and reply[6] in _DECRYPT_ALERTS:
        return CcsInjectionResult(
            vulnerable=True,
            detail="an early ChangeCipherSpec was taken: the next record did not decrypt")
    return CcsInjectionResult(
        detail="the server waited, then refused the record after the early ChangeCipherSpec")


@dataclass
class CcsInjectionResult:
    """The outcome of the CCS-injection probe."""

    vulnerable: bool = False
    detail: str = ""
    tested: bool = True  # False: no complete server flight, the early CCS was never sent


def _read_record(sock: socket.socket) -> Optional[bytes]:
    header = _recv_exact(sock, 5)
    if header is None:
        return None
    length = int.from_bytes(header[3:5], "big")
    fragment = _recv_exact(sock, length)  # returns b"" for a zero-length record
    if fragment is None:
        return None
    return header + fragment


@budget.probe
def check_heartbleed(
    host: str, port: int, sni: str = "", timeout: float = DEFAULT_TIMEOUT,
    connect: Optional[Connect] = None, offer: Offer = DEFAULT_OFFER,
) -> HeartbleedResult:
    """Probe for Heartbleed (CVE-2014-0160). Sends one malformed heartbeat.

    ``connect`` opens the connection; it defaults to a direct TCP connection (for
    an implicit-TLS port). A STARTTLS connector drives the plaintext upgrade first,
    so the same probe works on a STARTTLS service.
    """
    hello = _client_hello(offer, sni, heartbeat=True)
    opener: Connect = connect if connect is not None else budget.connect
    try:
        sock = budget.open_connection(opener, (host, port), timeout)
    except OSError:
        return HeartbleedResult(detail="connection failed", tested=False)
    try:
        sock.settimeout(timeout)
        sock.sendall(hello)
        first = _read_record(sock)
        if first is None:
            return HeartbleedResult(detail="no response from the server", tested=False)
        if first[0] != CONTENT_TYPE_HANDSHAKE:
            # An alert (or anything but its hello): the server refused the probe's hello.
            return HeartbleedResult(detail="the server refused the probe's hello", tested=False)
        sock.sendall(_record(CONTENT_TYPE_HEARTBEAT, offer, _MALFORMED_HEARTBEAT))
        # Read on past the rest of the flight; a heartbeat record is the tell. Silence or a
        # close after the heartbeat is the patched server's answer, not a lost one.
        for _ in range(16):
            with budget.answers_in_silence():
                record = _read_record(sock)
            if record is None:
                break
            if record[0] == CONTENT_TYPE_HEARTBEAT:
                leaked = int.from_bytes(record[3:5], "big")
                if leaked > 3:  # more than the 3-byte request: memory came back
                    return HeartbleedResult(
                        vulnerable=True, detail=f"the server leaked {leaked} bytes"
                    )
                return HeartbleedResult(detail="the heartbeat was answered without a leak")
            if record[0] == CONTENT_TYPE_ALERT:
                return HeartbleedResult(detail="the server refused the heartbeat")
    except OSError:
        return HeartbleedResult(detail="network error during the probe", tested=False)
    finally:
        sock.close()
    return HeartbleedResult(detail="no heartbeat response")


@budget.probe
def check_ccs_injection(
    host: str, port: int, sni: str = "", timeout: float = DEFAULT_TIMEOUT,
    connect: Optional[Connect] = None, offer: Offer = DEFAULT_OFFER,
) -> CcsInjectionResult:
    """Probe for CCS injection (CVE-2014-0224). Sends a ChangeCipherSpec too early.

    A patched server rejects it with an alert; a vulnerable one accepts it -- and
    then waits, silently, for the rest of a handshake keyed from an empty secret.
    ``connect`` opens the connection (direct, or a STARTTLS upgrade).
    """
    hello = _client_hello(offer, sni)
    opener: Connect = connect if connect is not None else budget.connect
    try:
        sock = budget.open_connection(opener, (host, port), timeout)
    except OSError:
        return CcsInjectionResult(detail="connection failed", tested=False)
    try:
        sock.settimeout(timeout)
        sock.sendall(hello)
        _flight, error = _read_flight(sock)
        if error is not None:
            return CcsInjectionResult(detail="no complete server flight", tested=False)
        sock.sendall(_record(CONTENT_TYPE_CHANGE_CIPHER_SPEC, offer, _EARLY_CHANGE_CIPHER_SPEC))
        try:
            with budget.answers_in_silence():  # held open, closed or reset: each a verdict
                reply = sock.recv(5)
        except budget.TimeLimitError:
            # The tool stopped listening (its time ran out, or the scan was cancelled) before
            # the probe's own timeout: no silence was observed (R3-B-02). Noted as a cut.
            return CcsInjectionResult(detail="not measured: the time limit was reached",
                                      tested=False)
        except (TimeoutError, socket.timeout):
            # Neither an alert nor a close. socket.timeout only became an alias of
            # TimeoutError in 3.10; on the 3.9 the tool still supports it is a distinct
            # OSError subclass, so it must be named explicitly.
            return _after_silence(sock, offer)
        if not reply:
            return CcsInjectionResult(detail="the server closed on the early ChangeCipherSpec")
        if reply[0] == CONTENT_TYPE_ALERT:
            return CcsInjectionResult(detail="the server rejected the early ChangeCipherSpec")
        return CcsInjectionResult(
            vulnerable=True, detail="the server tolerated an early ChangeCipherSpec"
        )
    except OSError:
        return CcsInjectionResult(detail="network error during the probe", tested=False)
    finally:
        sock.close()
