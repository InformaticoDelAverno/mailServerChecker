"""The ROBOT probe: is the server a Bleichenbacher (RSA padding) oracle?

ROBOT (Return Of Bleichenbacher's Oracle Threat, 2017) is the Bleichenbacher attack
reborn: a server that does RSA key exchange (a ``TLS_RSA_*`` suite, static RSA key
transport) and answers *differently* to a ClientKeyExchange whose PKCS#1 v1.5 padding
is valid versus invalid leaks one bit per query -- enough to decrypt a recorded session
or forge a signature with the server's key.

The probe sends several ClientKeyExchange messages that differ only in whether their
padding is well-formed, each followed by a ChangeCipherSpec and a deliberately-wrong
Finished, and watches how the server answers. A hardened server answers every one the
same way (it treats invalid padding as a random premaster and fails the Finished check
identically, RFC 5246 7.4.7.1); a server that distinguishes them is an oracle. A
differential is only reported when it *reproduces*, so a one-off network hiccup does not
read as a finding.

This sends crafted, handshake-breaking traffic, so it runs only behind ``--active`` and
against a server you are authorised to test. It detects a direct response oracle (a
different alert, close or silence); a timing-only oracle is out of scope.
"""

from __future__ import annotations

import socket
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from .. import budget
from ..crypto.rsa import acceptable_key
from ..pki.certificates import _parse_certificate_message, _signed_cert
from . import accepted
from .active import _read_record
from .constants import (
    CONTENT_TYPE_ALERT,
    CONTENT_TYPE_CHANGE_CIPHER_SPEC,
    CONTENT_TYPE_HANDSHAKE,
    PROTOCOL_VERSIONS,
    ProtocolVersionSpec,
)
from .messages import build_client_hello, parse_server_hello
from .probe import CLIENT_CERTIFICATE_REQUIRED, DEFAULT_TIMEOUT, Connect
from .tls12 import (
    _EMPTY_CERTIFICATE,
    DEFAULT_OFFER,
    Offer,
    _flight_requests_certificate,
    _read_flight,
    probe_client_certificate,
)
from .wire import TlsError

_TLS12 = PROTOCOL_VERSIONS[1]
def static_rsa_suites() -> List[int]:
    """Every static-RSA key-transport suite (``TLS_RSA_WITH_*``), the accepted ones first:
    what the probe offers when the scan measured none in particular. Normally it offers the
    ones the service accepted in the version asked."""
    return accepted.suites(lambda name: name.startswith("TLS_RSA_WITH_"))
_GROUPS = [0x001D, 0x0017, 0x0018]
_SIGNATURE_SCHEMES = [0x0403, 0x0503, 0x0804, 0x0805, 0x0401, 0x0501]
_HS_CLIENT_KEY_EXCHANGE = 16
_HS_CERTIFICATE = 11
#: The alert a server sends to a record of a version it did not negotiate: it never read
#: the ClientKeyExchange, so five of them are no answer to the padding at all.
_PROTOCOL_VERSION_ALERT = "alert:70"
#: What the probe's own connection yields when it got no ServerHello flight to answer -- a
#: failure before the ClientKeyExchange was sent. One after it ("reset") is an answer.
_NO_FLIGHT = ("no-connection", "no-flight", "error")
#: The label of a connection reset or broken once the ClientKeyExchange went: the oracle of
#: the ROBOT paper that tells padding apart by an alert against a TCP reset (R7-01).
_RESET = "reset"


@dataclass
class RobotResult:
    """The outcome of the ROBOT (Bleichenbacher oracle) probe."""

    vulnerable: bool = False
    tested: bool = False  # whether the oracle test actually ran (the server offered RSA kx)
    detail: str = ""


def _pkcs1(modulus_length: int, message: bytes) -> bytes:
    """A well-formed PKCS#1 v1.5 type-2 block: 00 02, nonzero padding, 00, then message."""
    padding = b"\x42" * (modulus_length - len(message) - 3)  # >= 8 nonzero bytes
    return b"\x00\x02" + padding + b"\x00" + message


def _padded_blocks(modulus_length: int, version: int = 0x0303) -> List[Tuple[str, bytes]]:
    """The plaintext blocks whose only difference is PKCS#1 padding validity, before RSA
    encryption. The first two are well-formed padding, the last three malformed. The
    premaster starts with the version the ClientHello asked for (RFC 5246 7.4.7.1)."""
    # a fixed 48-byte premaster (client_version + zeros)
    premaster = version.to_bytes(2, "big") + b"\x00" * 46
    filler = b"\x42" * (modulus_length - 2)
    return [
        ("correct", _pkcs1(modulus_length, premaster)),
        ("wrong_version", _pkcs1(modulus_length, b"\x02\x02" + b"\x00" * 46)),
        ("bad_second_byte", b"\x00\x01" + filler),  # not 00 02
        ("no_null_delimiter", b"\x00\x02" + filler),  # 00 02 but never a 00 to end padding
        ("null_in_padding", b"\x00\x02\x00" + b"\x42" * (modulus_length - 3)),  # 00 too early
    ]


def _encrypted_vectors(modulus: int, exponent: int, version: int = 0x0303,
                       ) -> List[Tuple[str, bytes]]:
    """The ClientKeyExchange messages for each padding block, RSA-encrypted to the key."""
    modulus_length = (modulus.bit_length() + 7) // 8
    vectors = []
    for name, block in _padded_blocks(modulus_length, version):
        ciphertext = pow(int.from_bytes(block, "big"), exponent, modulus)
        encrypted = ciphertext.to_bytes(modulus_length, "big")
        body = len(encrypted).to_bytes(2, "big") + encrypted  # EncryptedPreMasterSecret
        message = bytes([_HS_CLIENT_KEY_EXCHANGE]) + len(body).to_bytes(3, "big") + body
        vectors.append((name, message))
    return vectors


def _client_hello(sni: str, version: ProtocolVersionSpec = _TLS12,
                  suites: Optional[List[int]] = None) -> bytes:
    return build_client_hello(
        version, suites or static_rsa_suites(), server_name=sni, groups=_GROUPS,
        signature_schemes=_SIGNATURE_SCHEMES,
    )


def _record(content_type: int, version: int, body: bytes) -> bytes:
    """A plaintext record in the negotiated version: a server rejects one of another version
    (OpenSSL with ``protocol_version``) before it reads what it carries."""
    return bytes([content_type]) + version.to_bytes(2, "big") + len(body).to_bytes(2, "big") + body


def _server_hello_choice(flight: bytes) -> Tuple[Optional[int], Optional[int]]:
    """The cipher suite and the version the server chose, from the ServerHello at the head
    of the flight; ``(None, None)`` when it cannot be read."""
    try:
        length = int.from_bytes(flight[1:4], "big")
        hello = parse_server_hello(flight[4 : 4 + length])
        return hello.cipher_suite, hello.negotiated_version
    except (TlsError, IndexError):
        return None, None


def _classify(sock: socket.socket) -> str:
    """A compact label for how the server answered our ClientKeyExchange flight."""
    record = _read_record(sock)  # None on a close or a timeout
    if record is None:
        return "no-response"
    if record[0] == CONTENT_TYPE_ALERT and len(record) >= 7:
        return f"alert:{record[6]}"  # the alert description byte -- the useful distinction
    return f"record:{record[0]}"


def _leaf_rsa_from_flight(flight: bytes) -> Optional[Tuple[int, int]]:
    """The leaf certificate's RSA ``(modulus, exponent)`` from the flight's Certificate
    message, or ``None`` when there is no certificate, it cannot be read (a server sent a
    malformed one: the probe then has no key to test, never a crash), or it is not RSA."""
    position = 0
    while position + 4 <= len(flight):
        length = int.from_bytes(flight[position + 1 : position + 4], "big")
        if flight[position] == _HS_CERTIFICATE:
            try:
                ders = _parse_certificate_message(flight[position + 4 : position + 4 + length])
            except TlsError:
                return None
            signed = _signed_cert(ders[0]) if ders else None
            return signed.rsa_key if signed is not None else None
        position += 4 + length
    return None


@budget.probe
def _negotiate(
    host: str, port: int, sni: str, timeout: float, connect: Optional[Connect] = None,
    version: ProtocolVersionSpec = _TLS12, suites: Optional[List[int]] = None,
) -> Tuple[Optional[int], Optional[int], Optional[Tuple[int, int]]]:
    """The cipher and version the server chose and the leaf's RSA key, from one handshake --
    so a server that speaks *only* static RSA is still tested with its own certificate."""
    opener = connect or budget.connect
    try:
        sock = budget.open_connection(opener, (host, port), timeout)
    except OSError:
        return None, None, None
    try:
        sock.settimeout(timeout)
        sock.sendall(_client_hello(sni, version, suites))
        flight, error = _read_flight(sock)
        if error is not None:
            return None, None, None
        cipher, chosen = _server_hello_choice(flight)
        return cipher, chosen, _leaf_rsa_from_flight(flight)
    except OSError:
        return None, None, None
    finally:
        sock.close()


@budget.probe
def _probe_round(
    host: str, port: int, sni: str, timeout: float, vectors: List[Tuple[str, bytes]],
    connect: Optional[Connect] = None, version: ProtocolVersionSpec = _TLS12,
    suites: Optional[List[int]] = None,
) -> Dict[str, str]:
    """Send each padding vector on its own connection and label the server's answer. Every
    record carries the negotiated version (the ClientHello's): a server that negotiated TLS
    1.0 rejects a TLS 1.2 record before it decrypts anything."""
    opener = connect or budget.connect
    responses: Dict[str, str] = {}
    change_cipher_spec = _record(CONTENT_TYPE_CHANGE_CIPHER_SPEC, version.code, b"\x01")
    # A handshake record where an encrypted Finished should be: 40 bytes the server cannot
    # authenticate, so the only thing that varies its reaction is the ClientKeyExchange.
    garbage_finished = _record(CONTENT_TYPE_HANDSHAKE, version.code, b"\x00" * 40)
    for name, cke in vectors:
        try:
            sock = budget.open_connection(opener, (host, port), timeout)
        except OSError:
            responses[name] = "no-connection"
            continue
        sent = False
        try:
            sock.settimeout(timeout)
            sock.sendall(_client_hello(sni, version, suites))
            flight, error = _read_flight(sock)
            if error is not None:
                responses[name] = "no-flight"
            else:
                # A server that asks for a client certificate gets an empty one before the
                # ClientKeyExchange, as in every probe (R12-03).
                requested = _flight_requests_certificate(flight)
                if requested:
                    responses[_CERTIFICATE_ASKED] = "yes"
                record = _record(CONTENT_TYPE_HANDSHAKE, version.code,
                                 (_EMPTY_CERTIFICATE if requested else b"") + cke)
                sent = True
                with budget.answers_in_silence():  # the oracle answers in alerts, closes,
                    sock.sendall(record)           # resets and silence alike
                    try:
                        sock.sendall(change_cipher_spec)
                        sock.sendall(garbage_finished)
                    except OSError:
                        # The server already answered the ClientKeyExchange and closed: its
                        # answer (an alert) is read below; the write that met the closed
                        # connection is not it (R7-01).
                        pass
                    responses[name] = _classify(sock)
        except OSError:
            # Before the ClientKeyExchange: nothing was asked. After it: the server's answer.
            responses[name] = _RESET if sent else "error"
        finally:
            sock.close()
    return responses


#: The key :func:`_probe_round` adds when the server asked for a client certificate.
_CERTIFICATE_ASKED = "*certificate*"
#: What a server that requires a client certificate answers the empty one with, whatever
#: padding follows: handshake_failure, bad_certificate, certificate_required, or a cut.
_CERTIFICATE_REFUSALS = ("alert:40", "alert:42", "alert:116", _RESET, "no-response")


def _certificate_required(responses: Dict[str, str]) -> bool:
    """Whether a round asked for a client certificate drew the same refusal for every vector
    (the empty certificate refused before any padding was read); removes the marker."""
    asked = responses.pop(_CERTIFICATE_ASKED, None) is not None
    answers = set(responses.values())
    return asked and len(answers) == 1 and answers <= set(_CERTIFICATE_REFUSALS)


def _certificate_optional(
    host: str, port: int, sni: str, timeout: float, connect: Optional[Connect],
    version: ProtocolVersionSpec, cipher: int,
) -> bool:
    """Whether the server takes an empty client certificate in the very exchange ROBOT asks
    in -- this version, this static-RSA suite: measured here, never borrowed from another
    version's probe (R14-01). Not measured (no answer) is not optional."""
    offer = Offer(version=version, suites=(cipher,), groups=DEFAULT_OFFER.groups)
    _requested, required, error = probe_client_certificate(host, port, sni, timeout,
                                                           connect=connect, offer=offer)
    return error is None and required is False


def _asked_nothing(responses: Dict[str, str]) -> bool:
    """Whether a round never put a padding to the server: a vector without a flight to answer,
    or every one refused for the record's version before it was read."""
    answers = set(responses.values())
    # Every vector refused for its version -- some then reset, as the refusal closed the
    # connection under the probe's next record -- never read a padding.
    return (any(answer in _NO_FLIGHT for answer in answers)
            or _PROTOCOL_VERSION_ALERT in answers <= {_PROTOCOL_VERSION_ALERT, _RESET})


def check_robot(
    host: str, port: int, sni: str = "", timeout: float = DEFAULT_TIMEOUT,
    connect: Optional[Connect] = None, version: ProtocolVersionSpec = _TLS12,
    suites: Optional[List[int]] = None,
) -> RobotResult:
    """Probe for a Bleichenbacher/ROBOT oracle in RSA key exchange (CVE-2017-13099 et al.),
    in ``version`` with ``suites`` (the static-RSA ones the scan measured in it; every one
    when none is given).

    One handshake gives the suite, version and leaf RSA key the server chose (the key is
    needed to encrypt the padding vectors). A server that picks none of the offered suites,
    another version, or whose flight never comes, was not asked anything: ``tested`` stays
    False and the caller says so -- never "not vulnerable". A padding differential is
    reported only when it reproduces on a second round. ``connect`` opens each connection
    (direct, or a STARTTLS upgrade).
    """
    offered = suites or static_rsa_suites()
    cipher, chosen, leaf_rsa = _negotiate(host, port, sni, timeout, connect, version, offered)
    if cipher not in offered or chosen != version.code:
        return RobotResult(detail="the server did not complete the probe's static-RSA handshake")
    if leaf_rsa is None:
        return RobotResult(detail="the certificate does not use an RSA key")
    if not acceptable_key(*leaf_rsa):
        # a key past the arithmetic caps (see crypto.rsa): not probed, and said so
        budget.note_failure()
        return RobotResult(detail="the certificate's RSA key is too large to probe with")
    vectors = _encrypted_vectors(*leaf_rsa, version.code)
    first = _probe_round(host, port, sni, timeout, vectors, connect, version, offered)
    if _certificate_required(first) and not _certificate_optional(
            host, port, sni, timeout, connect, version, cipher):
        # Every vector refused alike after the empty certificate: the certificate is required
        # -- unless a handshake of this version and this static-RSA suite completes with the
        # empty certificate, and then the same refusal is the server answering every padding
        # alike (R13, R14-01).
        return RobotResult(detail=CLIENT_CERTIFICATE_REQUIRED)
    if _asked_nothing(first):
        return RobotResult(detail="the server did not answer the probe's padding vectors")
    if len(set(first.values())) == 1:
        return RobotResult(tested=True, detail="the server answers every padding alike")
    second = _probe_round(host, port, sni, timeout, vectors, connect, version, offered)
    second.pop(_CERTIFICATE_ASKED, None)
    if first != second:
        return RobotResult(
            tested=True, detail="a padding differential appeared but did not reproduce"
        )
    return RobotResult(
        vulnerable=True, tested=True,
        detail="the server tells valid from invalid PKCS#1 padding apart (a Bleichenbacher oracle)",
    )
