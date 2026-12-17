"""Completing a TLS 1.0-1.2 handshake, so the tool talks to a server that has no TLS 1.3.

Where ``tls13.py`` completes a 1.3 handshake, this does the classic one: read the server's
flight, run the key exchange it chose, derive the keys with the PRF of the version the server
answered with, send the ClientKeyExchange/Finished and protect records. The HTTP layer uses it
to reach a 1.2-only server; the active probes that need an established session (client
renegotiation, STARTTLS injection, the SASL mechanisms inside TLS, the client certificate) use
it to reach whatever the server accepts, so a server the client could not speak to is never
taken for one that refused what the probe asked (R5-01).

It offers every suite it can complete -- ECDHE over X25519 and the NIST and Brainpool curves,
DHE, and static RSA, each with AES-GCM, ChaCha20-Poly1305 or AES-CBC with HMAC -- and follows
the version the server answers with (TLS 1.0, 1.1 or 1.2). A probe can narrow the offer to what
the scan measured (:class:`Offer`). The server's signature over its parameters is not checked:
this exists to talk to the server, not to authenticate it.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import os
import socket
import threading
from dataclasses import dataclass
from typing import Callable, Dict, Iterator, List, Optional, Sequence, Tuple

from .. import budget
from ..crypto import aes, aesgcm, chacha, ec, x25519
from ..crypto.rsa import acceptable_key
from ..models import KeyExchangeGroup
from ..pki.certificates import _parse_certificate_message, _signed_cert
from . import accepted
from .constants import (
    CONTENT_TYPE_ALERT,
    CONTENT_TYPE_APPLICATION_DATA,
    CONTENT_TYPE_CHANGE_CIPHER_SPEC,
    CONTENT_TYPE_HANDSHAKE,
    EXT_ALPN,
    EXT_RENEGOTIATION_INFO,
    NAMED_GROUPS,
    PROTOCOL_VERSIONS,
    SIGNATURE_SCHEMES,
    ProtocolVersionSpec,
    alert_description,
)
from .messages import ServerHello, build_client_hello, parse_server_hello
from .probe import (
    CLIENT_CERTIFICATE_REQUIRED,
    DEFAULT_TIMEOUT,
    MAX_HANDSHAKE_BYTES,
    MAX_HANDSHAKE_RECORDS,
    MAX_RESPONSE_BYTES,
    RESPONSE_TOO_LONG,
    Connect,
    _recv_exact,
)
from .wire import Reader, TlsError

#: The most records one request's answer may take (an HTTPS policy is a few): a server that
#: answers with session tickets or empty records without end is not read past this.
_MAX_RESPONSE_RECORDS = 1024

_TLS12 = PROTOCOL_VERSIONS[1]
#: The versions this client completes, by wire code (RFC 2246, 4346, 5246).
_TLS10, _TLS11, _TLS12_CODE = 0x0301, 0x0302, 0x0303
#: Signature schemes offered: SHA-2 first, SHA-1 last (an old server signs with nothing else).
#: Every scheme the enumeration's hello offers (DSA included): a DHE-DSS suite the service
#: accepted can then be negotiated (R11).
_SIGNATURE_SCHEMES = accepted.SIGNATURE_SCHEMES_OFFERED
_HS_SERVER_HELLO = 2
_HS_CERTIFICATE = 11
_HS_CERTIFICATE_REQUEST = 13
_HS_SERVER_KEY_EXCHANGE = 12
_HS_SERVER_HELLO_DONE = 14
_HS_CLIENT_KEY_EXCHANGE = 16
_HS_FINISHED = 20
_HS_CERTIFICATE_STATUS = 22


# --------------------------------------------------------------------------- #
# What the client can complete, and what a probe offers
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class _Suite:
    """How one cipher suite is completed: its key exchange, its record protection and the
    hash of its PRF (TLS 1.2; 1.0 and 1.1 have one PRF for every suite)."""

    key_exchange: str  # "ECDHE", "DHE" or "RSA"
    cipher: str  # "GCM", "CHACHA" or "CBC"
    key_length: int
    mac: str = ""  # the HMAC hash of a CBC suite
    prf: str = "sha256"

    @property
    def tls12_only(self) -> bool:
        """AEAD suites and SHA-2 HMAC suites exist only in TLS 1.2 (RFC 5246, 5288, 5289)."""
        return self.cipher != "CBC" or self.mac != "sha1"


def _suites(key_exchange: str, codes: Sequence[Tuple[int, str, int, str, str]],
            ) -> Dict[int, _Suite]:
    return {code: _Suite(key_exchange, cipher, length, mac, prf)
            for code, cipher, length, mac, prf in codes}


#: Every suite this client completes, in the order it prefers them: ECDHE before DHE before
#: static RSA, AEAD before CBC. Both certificate types of ECDHE (RSA, ECDSA) and of DHE (RSA,
#: DSS) complete alike, since the server's signature is not checked.
SUITES: Dict[int, _Suite] = {
    **_suites("ECDHE", [
        (0xC02F, "GCM", 16, "", "sha256"), (0xC02B, "GCM", 16, "", "sha256"),
        (0xC030, "GCM", 32, "", "sha384"), (0xC02C, "GCM", 32, "", "sha384"),
        (0xCCA8, "CHACHA", 32, "", "sha256"), (0xCCA9, "CHACHA", 32, "", "sha256"),
        (0xC027, "CBC", 16, "sha256", "sha256"), (0xC023, "CBC", 16, "sha256", "sha256"),
        (0xC028, "CBC", 32, "sha384", "sha384"), (0xC024, "CBC", 32, "sha384", "sha384"),
        (0xC013, "CBC", 16, "sha1", "sha256"), (0xC009, "CBC", 16, "sha1", "sha256"),
        (0xC014, "CBC", 32, "sha1", "sha256"), (0xC00A, "CBC", 32, "sha1", "sha256"),
    ]),
    **_suites("DHE", [
        (0x009E, "GCM", 16, "", "sha256"), (0x00A2, "GCM", 16, "", "sha256"),
        (0x009F, "GCM", 32, "", "sha384"), (0x00A3, "GCM", 32, "", "sha384"),
        (0xCCAA, "CHACHA", 32, "", "sha256"),
        (0x0067, "CBC", 16, "sha256", "sha256"), (0x0040, "CBC", 16, "sha256", "sha256"),
        (0x006B, "CBC", 32, "sha256", "sha256"), (0x006A, "CBC", 32, "sha256", "sha256"),
        (0x0033, "CBC", 16, "sha1", "sha256"), (0x0032, "CBC", 16, "sha1", "sha256"),
        (0x0039, "CBC", 32, "sha1", "sha256"), (0x0038, "CBC", 32, "sha1", "sha256"),
    ]),
    **_suites("RSA", [
        (0x009C, "GCM", 16, "", "sha256"), (0x009D, "GCM", 32, "", "sha384"),
        (0x003C, "CBC", 16, "sha256", "sha256"), (0x003D, "CBC", 32, "sha256", "sha256"),
        (0x002F, "CBC", 16, "sha1", "sha256"), (0x0035, "CBC", 32, "sha1", "sha256"),
    ]),
}

_X25519 = 0x001D
#: The named curves this client completes an ECDHE exchange over (RFC 8422, RFC 7027).
_CURVES: Dict[int, ec.Curve] = {
    0x0017: ec.P256, 0x0018: ec.P384, 0x0019: ec.P521,
    0x001A: ec.BRAINPOOL_P256R1, 0x001B: ec.BRAINPOOL_P384R1, 0x001C: ec.BRAINPOOL_P512R1,
}
GROUPS: List[int] = [_X25519, *_CURVES]

#: The largest finite-field prime this client takes part in a DHE exchange over.
_MAX_DHE_PRIME_BYTES = 1024  # 8192 bits, RFC 7919's largest group


@dataclass(frozen=True)
class Offer:
    """What a probe's ClientHello offers: the version to ask for, the suites and the groups.
    The default is everything this client completes, asked for as TLS 1.2."""

    version: ProtocolVersionSpec = _TLS12
    suites: Tuple[int, ...] = tuple(SUITES)
    groups: Tuple[int, ...] = tuple(GROUPS)


DEFAULT_OFFER = Offer()

#: The versions a measured offer may ask for, best first.
_OFFER_VERSIONS = [spec for spec in PROTOCOL_VERSIONS if spec.code in (_TLS12_CODE, _TLS11,
                                                                       _TLS10)]


def measured_offer(
    versions: Sequence[str], suites: Sequence[int], groups: Sequence[int],
) -> Optional[Offer]:
    """The offer built from what the scan measured: the best of TLS 1.0-1.2 the server
    accepted, every suite it accepted (those this client completes first, so the server picks
    one of them), then the rest this client completes; the groups it accepted first, then the
    rest. ``None`` when it accepted none of TLS 1.0-1.2: a probe of those versions does not
    apply. ``versions`` are protocol ids (``tls1_2``), ``suites`` and ``groups`` wire codes."""
    version = next((spec for spec in _OFFER_VERSIONS if spec.id in versions), None)
    if version is None:
        return None
    completes = [code for code in suites if code in SUITES]
    others = [code for code in suites if code not in SUITES]
    ordered = completes + [code for code in SUITES if code not in completes] + others
    offered_groups = [code for code in groups if code in _CURVES or code == _X25519]
    return Offer(version=version, suites=tuple(ordered),
                 groups=tuple(offered_groups + [code for code in GROUPS
                                                if code not in offered_groups]))


_MEASURED = threading.local()


@contextlib.contextmanager
def offering() -> Iterator[None]:
    """A scope -- one service's scan -- in which :func:`offer_measured` may set the offer the
    TLS 1.0-1.2 probes make by default; cleared when it ends."""
    previous = getattr(_MEASURED, "offer", None)
    _MEASURED.offer = None
    try:
        yield
    finally:
        _MEASURED.offer = previous


def offer_measured(offer: Optional[Offer]) -> None:
    """From now on in this scope, a probe given :data:`DEFAULT_OFFER` offers ``offer`` (what
    the scan measured, :func:`measured_offer`) instead: one base for every TLS 1.0-1.2 probe,
    the same as the handshake the server accepted (R9)."""
    _MEASURED.offer = offer


def _client_hello(offer: Offer, sni: str, **extensions: object) -> bytes:
    """The probe's ClientHello for ``offer`` (the scope's measured offer for the default)."""
    if offer is DEFAULT_OFFER:
        offer = getattr(_MEASURED, "offer", None) or DEFAULT_OFFER
    return build_client_hello(
        offer.version, list(offer.suites), server_name=sni, groups=list(offer.groups),
        signature_schemes=_SIGNATURE_SCHEMES, **extensions)  # type: ignore[arg-type]


# --------------------------------------------------------------------------- #
# The PRF and the record protection
# --------------------------------------------------------------------------- #


def _p_hash(hash_name: str, secret: bytes, seed: bytes, length: int) -> bytes:
    """P_hash of RFC 5246 5."""
    output = b""
    a = seed
    while len(output) < length:
        a = hmac.new(secret, a, hash_name).digest()
        output += hmac.new(secret, a + seed, hash_name).digest()
    return output[:length]


def _prf(secret: bytes, label: bytes, seed: bytes, length: int,
         hash_name: str = "sha256") -> bytes:
    """The TLS 1.2 PRF, P_<hash> (RFC 5246 5); ``hash_name`` empty is the TLS 1.0/1.1 PRF,
    P_MD5 XOR P_SHA-1 over the two halves of the secret (RFC 2246 5)."""
    if hash_name:
        return _p_hash(hash_name, secret, label + seed, length)
    half = (len(secret) + 1) // 2
    md5 = _p_hash("md5", secret[:half], label + seed, length)
    sha1 = _p_hash("sha1", secret[len(secret) - half:], label + seed, length)
    return bytes(x ^ y for x, y in zip(md5, sha1))


_MAC_LENGTHS = {"": 0, "sha1": 20, "sha256": 32, "sha384": 48}


class _Protection:
    """One direction of the protected record layer: AES-GCM or ChaCha20-Poly1305 (RFC 5288,
    7905), or AES-CBC with HMAC (RFC 5246 6.2.3.2; an implicit, chained IV in TLS 1.0)."""

    def __init__(self, version: int, suite: _Suite, mac_key: bytes, key: bytes,
                 iv: bytes) -> None:
        self.version, self.suite = version, suite
        self.mac_key, self.key, self.iv = mac_key, key, iv
        self.sequence = 0
        self._schedule = aes.expand_key(key) if suite.cipher == "CBC" else None

    def _header(self, content_type: int, length: int) -> bytes:
        return bytes([content_type]) + self.version.to_bytes(2, "big") + length.to_bytes(2, "big")

    def _mac(self, content_type: int, data: bytes) -> bytes:
        return hmac.new(self.mac_key, self.sequence.to_bytes(8, "big")
                        + self._header(content_type, len(data)) + data,
                        self.suite.mac).digest()

    def seal(self, content_type: int, plaintext: bytes) -> bytes:
        """The record carrying ``plaintext``, protected with the next sequence number."""
        aad = self.sequence.to_bytes(8, "big") + self._header(content_type, len(plaintext))
        if self.suite.cipher == "GCM":
            explicit = self.sequence.to_bytes(8, "big")
            ciphertext, tag = aesgcm.encrypt(self.key, self.iv + explicit, plaintext, aad)
            payload = explicit + ciphertext + tag
        elif self.suite.cipher == "CHACHA":
            ciphertext, tag = chacha.encrypt(self.key, self._chacha_nonce(), plaintext, aad)
            payload = ciphertext + tag
        else:
            payload = self._seal_cbc(content_type, plaintext)
        self.sequence += 1
        return self._header(content_type, len(payload)) + payload

    def _chacha_nonce(self) -> bytes:
        padded = bytes(4) + self.sequence.to_bytes(8, "big")
        return bytes(x ^ y for x, y in zip(self.iv, padded))

    def _seal_cbc(self, content_type: int, plaintext: bytes) -> bytes:
        assert self._schedule is not None
        data = plaintext + self._mac(content_type, plaintext)
        pad = 15 - len(data) % 16
        data += bytes([pad]) * (pad + 1)
        explicit = b"" if self.version == _TLS10 else os.urandom(16)
        previous = self.iv if self.version == _TLS10 else explicit
        blocks = []
        for start in range(0, len(data), 16):
            previous = aes.encrypt_block(
                bytes(x ^ y for x, y in zip(data[start:start + 16], previous)), self._schedule)
            blocks.append(previous)
        if self.version == _TLS10:
            self.iv = previous  # TLS 1.0 chains the IV across records (RFC 2246 6.2.3.2)
        return explicit + b"".join(blocks)

    def open(self, content_type: int, fragment: bytes) -> Optional[bytes]:
        """The plaintext of a protected record, or ``None`` when it does not authenticate."""
        if self.suite.cipher == "GCM":
            if len(fragment) < 24:  # 8-byte explicit nonce + 16-byte tag
                return None
            explicit, ciphertext, tag = fragment[:8], fragment[8:-16], fragment[-16:]
            aad = self.sequence.to_bytes(8, "big") + self._header(content_type, len(ciphertext))
            plaintext = aesgcm.decrypt(self.key, self.iv + explicit, ciphertext, aad, tag)
        elif self.suite.cipher == "CHACHA":
            if len(fragment) < 16:
                return None
            ciphertext, tag = fragment[:-16], fragment[-16:]
            aad = self.sequence.to_bytes(8, "big") + self._header(content_type, len(ciphertext))
            plaintext = chacha.decrypt(self.key, self._chacha_nonce(), ciphertext, aad, tag)
        else:
            plaintext = self._open_cbc(content_type, fragment)
        if plaintext is not None:
            self.sequence += 1
        return plaintext

    def _open_cbc(self, content_type: int, fragment: bytes) -> Optional[bytes]:
        assert self._schedule is not None
        if self.version != _TLS10:
            previous, fragment = fragment[:16], fragment[16:]
        else:
            previous = self.iv
        mac_length = _MAC_LENGTHS[self.suite.mac]
        if not fragment or len(fragment) % 16 or len(fragment) < mac_length + 1:
            return None
        data = b""
        for start in range(0, len(fragment), 16):
            block = fragment[start:start + 16]
            data += bytes(x ^ y for x, y in zip(aes.decrypt_block(block, self._schedule),
                                                previous))
            previous = block
        if self.version == _TLS10:
            self.iv = previous
        pad = data[-1]
        if pad + 1 + mac_length > len(data) or data[-pad - 1:] != bytes([pad]) * (pad + 1):
            return None
        plaintext, mac = data[:-pad - 1 - mac_length], data[-pad - 1 - mac_length:-pad - 1]
        if not hmac.compare_digest(mac, self._mac(content_type, plaintext)):
            return None
        return plaintext


# --------------------------------------------------------------------------- #
# The server flight
# --------------------------------------------------------------------------- #


def _read_record(sock: socket.socket) -> Optional[Tuple[bytes, bytes]]:
    header = _recv_exact(sock, 5)
    if header is None:
        return None
    length = int.from_bytes(header[3:5], "big")
    fragment = _recv_exact(sock, length)
    if fragment is None:
        return None
    return header, fragment


def _messages(buffer: bytes) -> List[Tuple[int, bytes]]:
    """The complete handshake messages in ``buffer``, as (type, body)."""
    messages: List[Tuple[int, bytes]] = []
    position = 0
    while position + 4 <= len(buffer):
        length = int.from_bytes(buffer[position + 1 : position + 4], "big")
        if position + 4 + length > len(buffer):
            break
        messages.append((buffer[position], buffer[position + 4 : position + 4 + length]))
        position += 4 + length
    return messages


def _has_server_hello_done(buffer: bytes) -> bool:
    return any(kind == _HS_SERVER_HELLO_DONE for kind, _body in _messages(buffer))


def _flight_message(buffer: bytes, kind: int) -> Optional[bytes]:
    """The body of the first ``kind`` message of the flight, if there is one."""
    return next((body for message, body in _messages(buffer) if message == kind), None)


def _flight_requests_certificate(buffer: bytes) -> bool:
    """Whether the flight includes a CertificateRequest -- the server wants a client cert."""
    return _flight_message(buffer, _HS_CERTIFICATE_REQUEST) is not None


def _read_flight(sock: socket.socket) -> Tuple[bytes, Optional[str]]:
    """Read handshake records up to ServerHelloDone; return the handshake bytes."""
    buffer = b""
    records = 0
    while not _has_server_hello_done(buffer):
        records += 1
        if records > MAX_HANDSHAKE_RECORDS or len(buffer) > MAX_HANDSHAKE_BYTES:
            return b"", "the server's handshake does not end"
        record = _read_record(sock)
        if record is None:
            # Cut before the flight ended (a timeout is noted where it happens): a failure of
            # the network, never a refusal -- unless nothing at all came back, which the
            # control question may still show to be one.
            budget.note_lost(budget.CLOSED if not buffer and records == 1 else budget.NETWORK)
            return b"", "connection closed during the handshake"
        header, fragment = record
        if header[0] == CONTENT_TYPE_ALERT and len(fragment) >= 2:
            return b"", f"server sent an alert: {alert_description(fragment[1])}"
        if header[0] != CONTENT_TYPE_HANDSHAKE:
            return b"", f"unexpected TLS record type {header[0]}"
        buffer += fragment
    return buffer, None


# --------------------------------------------------------------------------- #
# The key exchange
# --------------------------------------------------------------------------- #


def _ecdhe(parameters: bytes) -> Tuple[Optional[bytes], bytes, Optional[str]]:
    """The premaster and our public share from an ECDHE ServerKeyExchange (RFC 8422 5.4)."""
    if len(parameters) < 4 or parameters[0] != 3:  # ECCurveType.named_curve
        return None, b"", "the server offered no usable ECDHE parameters"
    group = int.from_bytes(parameters[1:3], "big")
    point = parameters[4 : 4 + parameters[3]]
    if parameters[3] == 0 or len(point) != parameters[3]:
        return None, b"", "the server offered no usable ECDHE parameters"
    if group == _X25519:
        private = os.urandom(32)
        secret = x25519.x25519(private, point) if len(point) == 32 else bytes(32)
        if secret == bytes(32):  # a short point, or a low-order one (RFC 7748 6.1)
            return None, b"", "the server's ECDHE point was invalid"
        return secret, x25519.x25519_base(private), None
    curve = _CURVES.get(group)
    if curve is None:
        return None, b"", "the server chose a curve this client does not complete"
    scalar, public = ec.generate_keypair(curve)
    shared = ec.ecdh_shared(curve, scalar, point)
    if shared is None:
        return None, b"", "the server's ECDHE point was invalid"
    return shared, ec.encode_public(curve, public), None


def _dhe(parameters: bytes) -> Tuple[Optional[bytes], bytes, Optional[str]]:
    """The premaster and our public value from a DHE ServerKeyExchange (RFC 5246 7.4.3)."""
    try:
        reader = Reader(parameters)
        prime = reader.read_vector(2)
        generator = int.from_bytes(reader.read_vector(2), "big")
        server_public = int.from_bytes(reader.read_vector(2), "big")
    except TlsError:
        return None, b"", "the server offered no usable DHE parameters"
    p = int.from_bytes(prime, "big")
    if (not 0 < len(prime) <= _MAX_DHE_PRIME_BYTES or p < 5 or p % 2 == 0
            or not 1 < generator < p - 1 or not 1 < server_public < p - 1):
        return None, b"", "the server offered no usable DHE parameters"
    private = int.from_bytes(os.urandom(32), "big") | 1
    public = pow(generator, private, p).to_bytes(len(prime), "big")
    shared = pow(server_public, private, p)
    # RFC 5246 8.1.2: the leading zero bytes of Z are stripped.
    return shared.to_bytes((shared.bit_length() + 7) // 8, "big"), public, None


def _rsa(flight: bytes, version: int) -> Tuple[Optional[bytes], bytes, Optional[str]]:
    """A premaster encrypted to the server certificate's RSA key (RFC 5246 7.4.7.1)."""
    body = _flight_message(flight, _HS_CERTIFICATE)
    try:
        chain = _parse_certificate_message(body) if body is not None else []
    except TlsError:
        chain = []
    leaf = _signed_cert(chain[0]) if chain else None
    key = leaf.rsa_key if leaf is not None else None
    if key is None or not acceptable_key(*key):
        return None, b"", "the server's certificate has no usable RSA key"
    modulus, exponent = key
    size = (modulus.bit_length() + 7) // 8
    if size < 48 + 11 or exponent < 3:
        # PKCS#1 v1.5 needs eight bytes of padding around the 48-byte premaster (RFC 8017
        # 7.2.1), and an exponent of 1 encrypts nothing: a key this small or this broken is
        # graded from the certificate, not used (R6-03).
        return None, b"", "the server's certificate has no usable RSA key"
    premaster = version.to_bytes(2, "big") + os.urandom(46)
    padding = bytes(byte or 1 for byte in os.urandom(size - len(premaster) - 3))
    block = int.from_bytes(b"\x00\x02" + padding + b"\x00" + premaster, "big")
    return premaster, pow(block, exponent, modulus).to_bytes(size, "big"), None


@dataclass
class _Session:
    """What one completed key exchange gives: the version and suite the server chose, the
    keys of both directions and the handshake so far."""

    version: int
    suite: _Suite
    master: bytes
    client: _Protection
    server: _Protection
    client_key_exchange: bytes
    hello: ServerHello
    transcript: bytes = b""
    server_finished: bool = False  # the server's protected Finished came: its handshake ended

    def finished(self, label: bytes) -> bytes:
        """The Finished message over the transcript so far (RFC 5246 7.4.9)."""
        if self.version == _TLS12_CODE:
            digest = hashlib.new(self.suite.prf, self.transcript).digest()
            verify_data = _prf(self.master, label, digest, 12, self.suite.prf)
        else:
            digest = hashlib.md5(self.transcript).digest() + hashlib.sha1(self.transcript).digest()
            verify_data = _prf(self.master, label, digest, 12, "")
        return bytes([_HS_FINISHED]) + len(verify_data).to_bytes(3, "big") + verify_data

    def plaintext(self, content_type: int, payload: bytes) -> bytes:
        """A record before the ChangeCipherSpec, in the negotiated version."""
        return (bytes([content_type]) + self.version.to_bytes(2, "big")
                + len(payload).to_bytes(2, "big") + payload)


def _server_hello(flight: bytes) -> Optional[ServerHello]:
    body = _flight_message(flight, _HS_SERVER_HELLO)
    if body is None:
        return None
    try:
        hello = parse_server_hello(body)
    except (TlsError, IndexError):
        return None
    return hello if len(hello.random) == 32 else None


def _key_block(version: int, suite: _Suite, master: bytes, client_random: bytes,
               server_random: bytes) -> Tuple[_Protection, _Protection]:
    """Both directions' protection from the master secret (RFC 5246 6.3)."""
    mac_length = _MAC_LENGTHS[suite.mac]
    iv_length = {"GCM": 4, "CHACHA": 12}.get(suite.cipher, 16 if version == _TLS10 else 0)
    total = 2 * (mac_length + suite.key_length + iv_length)
    prf_hash = suite.prf if version == _TLS12_CODE else ""
    block = _prf(master, b"key expansion", server_random + client_random, total, prf_hash)
    parts = []
    position = 0
    for length in (mac_length, mac_length, suite.key_length, suite.key_length,
                   iv_length, iv_length):
        parts.append(block[position:position + length])
        position += length
    client_mac, server_mac, client_key, server_key, client_iv, server_iv = parts
    return (_Protection(version, suite, client_mac, client_key, client_iv),
            _Protection(version, suite, server_mac, server_key, server_iv))


def _negotiate(hello: bytes, flight: bytes) -> Tuple[Optional[_Session], Optional[str]]:
    """The session the server's flight sets up with our ``hello``, or why it does not: a
    version, suite or group this client does not complete is said, never taken for a
    refusal."""
    server_hello = _server_hello(flight)
    if server_hello is None:
        return None, "the server did not send a usable ServerHello"
    offered_version = int.from_bytes(hello[9:11], "big")
    version = server_hello.negotiated_version
    if not _TLS10 <= version <= min(offered_version, _TLS12_CODE):
        return None, "the server answered with a version this client does not complete"
    suite = SUITES.get(server_hello.cipher_suite)
    if suite is None or (suite.tls12_only and version != _TLS12_CODE):
        return None, "the server chose a suite this client does not complete"
    if suite.key_exchange == "RSA":
        premaster, public, error = _rsa(flight, offered_version)
        key_exchange = len(public).to_bytes(2, "big") + public
    else:
        parameters = _flight_message(flight, _HS_SERVER_KEY_EXCHANGE) or b""
        premaster, public, error = (_ecdhe if suite.key_exchange == "ECDHE" else _dhe)(
            parameters)
        key_exchange = (bytes([len(public)]) if suite.key_exchange == "ECDHE"
                        else len(public).to_bytes(2, "big")) + public
    if premaster is None:
        return None, error
    client_random = hello[11:43]
    prf_hash = suite.prf if version == _TLS12_CODE else ""
    master = _prf(premaster, b"master secret", client_random + server_hello.random, 48,
                  prf_hash)
    client, server = _key_block(version, suite, master, client_random, server_hello.random)
    message = (bytes([_HS_CLIENT_KEY_EXCHANGE]) + len(key_exchange).to_bytes(3, "big")
               + key_exchange)
    return _Session(version, suite, master, client, server, message, server_hello,
                    hello[5:] + flight), None


def _run_handshake(
    sock: socket.socket, hello: bytes, timeout: float
) -> Tuple[Optional[_Session], bytes, Optional[str]]:
    """Send the ClientHello over an open ``sock``, read the flight, run the key exchange the
    server chose. Returns ``(session, flight, error)``; ``OSError`` propagates."""
    sock.settimeout(timeout)
    sock.sendall(hello)
    flight, error = _read_flight(sock)
    if error is not None:
        return None, flight, error
    session, error = _negotiate(hello, flight)
    return session, flight, error


_CHANGE_CIPHER_SPEC = b"\x01"


def _client_flight(session: _Session, certificate: Optional[bytes] = None) -> bytes:
    """Our second flight: [Certificate,] ClientKeyExchange, ChangeCipherSpec, Finished."""
    records = b""
    if certificate is not None:
        session.transcript += certificate
        records += session.plaintext(CONTENT_TYPE_HANDSHAKE, certificate)
    session.transcript += session.client_key_exchange
    records += session.plaintext(CONTENT_TYPE_HANDSHAKE, session.client_key_exchange)
    records += session.plaintext(CONTENT_TYPE_CHANGE_CIPHER_SPEC, _CHANGE_CIPHER_SPEC)
    finished = session.finished(b"client finished")
    session.transcript += finished
    return records + session.client.seal(CONTENT_TYPE_HANDSHAKE, finished)


# --------------------------------------------------------------------------- #
# The handshake and one request
# --------------------------------------------------------------------------- #


def _read_response(
    sock: socket.socket, session: _Session, is_complete: Callable[[bytes], bool]
) -> Tuple[bytes, Optional[str]]:
    """The server's reply to the request, read until ``is_complete``. Once our flight and the
    request are sent, how the server answers is its answer: silence, a close or a reset ends
    the reply with what was read, and is not a failure of the network. A reply past
    :data:`MAX_RESPONSE_BYTES` is cut there, with :data:`RESPONSE_TOO_LONG`."""
    response = b""
    records = 0
    received = 0
    protected = False
    while not is_complete(response) and records < _MAX_RESPONSE_RECORDS:
        records += 1
        try:
            with budget.answers_in_silence():
                record = _read_record(sock)
        except OSError:
            record = None
        if record is None:
            break
        header, payload = record
        received += len(payload)
        if received > MAX_RESPONSE_BYTES:
            return response, RESPONSE_TOO_LONG
        if header[0] == CONTENT_TYPE_CHANGE_CIPHER_SPEC:
            protected = True  # the server's write protection starts now
            continue
        if not protected:
            continue  # a plaintext NewSessionTicket before the server's ChangeCipherSpec
        opened = session.server.open(header[0], payload)
        session.server_finished = session.server_finished or (
            opened is not None and header[0] == CONTENT_TYPE_HANDSHAKE)
        if opened is None or header[0] == CONTENT_TYPE_ALERT:
            break
        if header[0] == CONTENT_TYPE_APPLICATION_DATA:
            response += opened
    return response, None


def _read_auth_verdict(sock: socket.socket) -> bool:
    """Read the server's reply to our certificate-less flight and say whether it *required*
    a client certificate: a fatal alert, a close or a reset means it refused (True); its
    first record after our Finished (its ChangeCipherSpec) means it accepted (False)."""
    try:
        with budget.answers_in_silence():
            record = _read_record(sock)
    except OSError:
        return True  # the server reset the connection: it refused the empty certificate
    if record is None:
        return True  # closed without completing
    return record[0][0] == CONTENT_TYPE_ALERT


#: A Certificate message with no certificate (RFC 5246 7.4.6).
_EMPTY_CERTIFICATE = bytes([_HS_CERTIFICATE]) + (3).to_bytes(3, "big") + (0).to_bytes(3, "big")


def _classify_client_auth(sock: socket.socket, session: _Session) -> bool:
    """Complete the handshake with an *empty* client certificate and watch: a server that
    requires one refuses it, one that merely requests it completes anyway."""
    try:
        with budget.answers_in_silence():
            sock.sendall(_client_flight(session, _EMPTY_CERTIFICATE))
    except OSError:
        return True  # refused mid-flight -> a client certificate is required
    return _read_auth_verdict(sock)


@budget.probe
def probe_client_certificate(
    host: str, port: int, sni: str = "", timeout: float = DEFAULT_TIMEOUT,
    connect: Optional[Connect] = None, offer: Offer = DEFAULT_OFFER,
) -> Tuple[Optional[bool], Optional[bool], Optional[str]]:
    """Whether a TLS 1.2 server requests a client certificate, and whether it requires one.

    Returns ``(requested, required, error)``. The CertificateRequest is a cleartext message
    in the server's first flight, so ``requested`` is read from that flight. To learn
    ``required``, the handshake is completed with an empty certificate: a server that
    enforces client auth refuses it (True), one that merely asks completes it (False).
    ``connect`` opens the connection (direct, or a STARTTLS upgrade).
    """
    hello = _client_hello(offer, sni)
    opener: Connect = connect if connect is not None else budget.connect
    try:
        sock = budget.open_connection(opener, (host, port), timeout)
    except OSError as exc:
        return None, None, f"connection failed: {exc}"
    try:
        session, flight, error = _run_handshake(sock, hello, timeout)
        if error is not None:
            return None, None, error
        if not _flight_requests_certificate(flight):
            return False, None, None
        assert session is not None  # no error means the key exchange was run
        return True, _classify_client_auth(sock, session), None
    except OSError as exc:
        return None, None, f"network error: {exc}"
    finally:
        sock.close()


def _flight_certificate_status(buffer: bytes) -> Optional[bytes]:
    """The OCSP response a CertificateStatus message staples to the flight (RFC 6066 8:
    status_type ocsp(1), then a 3-byte-length OCSPResponse), or ``None`` if absent."""
    body = _flight_message(buffer, _HS_CERTIFICATE_STATUS)
    if body is not None and len(body) >= 4 and body[0] == 1:  # CertificateStatusType.ocsp
        return body[4 : 4 + int.from_bytes(body[1:4], "big")]
    return None


@budget.probe
def probe_ocsp_stapling(
    host: str, port: int, sni: str = "", timeout: float = DEFAULT_TIMEOUT,
    connect: Optional[Connect] = None, offer: Offer = DEFAULT_OFFER,
) -> Tuple[Optional[bool], Optional[bytes]]:
    """Whether a TLS 1.2 server staples an OCSP response, and the response itself.

    Offering a status_request makes a stapling server send a CertificateStatus message in
    its cleartext flight (RFC 6066 8), so reading that flight reveals it without finishing
    the handshake. Returns ``(stapled, response)``: ``(None, None)`` on error, otherwise
    ``stapled`` is whether a response was stapled and ``response`` its DER (for verifying).
    ``connect`` opens the connection (direct, or a STARTTLS upgrade)."""
    hello = _client_hello(offer, sni, offer_status_request=True)
    opener: Connect = connect if connect is not None else budget.connect
    try:
        sock = budget.open_connection(opener, (host, port), timeout)
    except OSError:
        return None, None
    try:
        sock.settimeout(timeout)
        sock.sendall(hello)
        flight, error = _read_flight(sock)
        if error is not None:
            return None, None
        response = _flight_certificate_status(flight)
        return response is not None, response
    except OSError:
        return None, None
    finally:
        sock.close()


def _negotiated_alpn(flight: bytes) -> Optional[str]:
    """The ALPN protocol the server chose, from the ServerHello at the head of the flight.

    The ServerHello is always the flight's first handshake message (and the negotiation
    has already accepted one), so its ALPN extension -- if any -- is read straight from it.
    """
    try:
        length = int.from_bytes(flight[1:4], "big")
        server_hello = parse_server_hello(flight[4 : 4 + length])
        body = server_hello.extensions.get(EXT_ALPN)
        if body is None:
            return None
        return Reader(Reader(body).read_vector(2)).read_vector(1).decode("latin1")
    except (TlsError, IndexError):
        return None


def _answer_after_empty_certificate(
    sock: socket.socket, session: _Session, flight: bytes, flight_out: bytes,
    is_complete: Callable[[bytes], bool],
) -> Tuple[Optional[str], bytes, Optional[str]]:
    """Send our flight with an empty Certificate and the request, read the reply: no reply --
    an alert, a close, a reset -- is the server refusing the empty certificate."""
    with budget.answers_in_silence():
        with contextlib.suppress(OSError):  # a reset under the write: the same refusal
            sock.sendall(flight_out)
        # (the reply reader takes a close or a reset as the end of the reply)
        response, error = _read_response(sock, session, is_complete)
    if not response and error is None and not session.server_finished:
        # No answer and no Finished of the server: it refused the empty certificate. One that
        # finished its handshake took it -- an empty reply is then its answer (R12-03).
        return None, b"", CLIENT_CERTIFICATE_REQUIRED
    return _negotiated_alpn(flight), response, error


@budget.probe
def exchange_over_tls12(
    host: str,
    port: int,
    request: bytes,
    sni: str,
    timeout: float,
    alpn: List[str],
    is_complete: Callable[[bytes], bool],
    connect: Optional[Connect] = None,
    offer: Offer = DEFAULT_OFFER,
) -> Tuple[Optional[str], bytes, Optional[str]]:
    """Handshake offering ``alpn``, send ``request``, read until ``is_complete``.

    The TLS 1.2 counterpart of :func:`tls13.exchange_over_tls13`: returns
    ``(negotiated_alpn, response, error)`` so a caller can run a protocol chosen by
    ALPN (HTTP/2, a WebSocket upgrade, gRPC) over a 1.2-only server. ``connect`` opens
    the connection (direct, or a STARTTLS upgrade), so the exchange reaches a mail service.
    """
    hello = _client_hello(offer, sni, alpn=alpn)
    opener: Connect = connect if connect is not None else budget.connect
    try:
        sock = budget.open_connection(opener, (host, port), timeout)
    except OSError as exc:
        return None, b"", f"connection failed: {exc}"
    try:
        session, flight, error = _run_handshake(sock, hello, timeout)
        if error is not None:
            return None, b"", error
        assert session is not None
        # A server that asks for a client certificate gets an empty one (RFC 5246 7.4.6): one
        # that only asks answers the request, one that requires it does not (R10-04).
        requested = _flight_requests_certificate(flight)
        flight_out = _client_flight(session, _EMPTY_CERTIFICATE if requested else None)
        if request:
            flight_out += session.client.seal(CONTENT_TYPE_APPLICATION_DATA, request)
        # The flight and the request in one write, as in TLS 1.3: a server that requires a
        # certificate refuses the empty one and closes -- a reset after that is its refusal,
        # not a failure of the network (R11-02).
        if requested:
            return _answer_after_empty_certificate(sock, session, flight, flight_out,
                                                   is_complete)
        sock.sendall(flight_out)
        response, error = _read_response(sock, session, is_complete)
        return _negotiated_alpn(flight), response, error
    except OSError as exc:
        return None, b"", f"network error: {exc}"
    finally:
        sock.close()


# --------------------------------------------------------------------------- #
# Active probe: client-initiated renegotiation (CVE-2009-3555 / CVE-2011-1473)
# --------------------------------------------------------------------------- #


@dataclass
class RenegotiationResult:
    """The outcome of asking an established connection to renegotiate."""

    tested: bool  # whether a first handshake completed, so the probe could run at all
    accepted: bool = False  # the server began a new handshake (a ServerHello came back)
    secure: bool = False  # the first handshake negotiated RFC 5746 secure renegotiation
    detail: str = ""


def _flight_secure_renegotiation(flight: bytes) -> bool:
    """Whether the server's ServerHello carried renegotiation_info (RFC 5746 support)."""
    hello = _server_hello(flight)
    return hello is not None and EXT_RENEGOTIATION_INFO in hello.extensions


def _drain_server_finished(sock: socket.socket, session: _Session) -> bool:
    """Read the server's second flight through its protected Finished, so both ends are in
    the steady state. False if the handshake did not complete (an alert, a close, or a
    Finished that does not authenticate)."""
    seen_ccs = False
    for _ in range(MAX_HANDSHAKE_RECORDS):  # a server that sends records without end: no
        record = _read_record(sock)
        if record is None:
            return False
        header, fragment = record
        if header[0] == CONTENT_TYPE_CHANGE_CIPHER_SPEC:
            seen_ccs = True  # the server's write protection starts now
            continue
        if header[0] == CONTENT_TYPE_HANDSHAKE and not seen_ccs:
            continue  # a plaintext NewSessionTicket, sent before the server's CCS
        if header[0] == CONTENT_TYPE_HANDSHAKE:
            # A Finished that does not authenticate: the derived keys are wrong.
            return session.server.open(CONTENT_TYPE_HANDSHAKE, fragment) is not None
        return False  # an alert, premature application data, or an unexpected record
    return False


def _classify_renegotiation(sock: socket.socket, session: _Session) -> Tuple[bool, str]:
    """Read the server's answer to a renegotiation ClientHello: a ServerHello means it
    accepted, an alert (or a close) means it refused."""
    record = _read_record(sock)
    if record is None:
        return False, "the server closed the connection instead of renegotiating"
    header, fragment = record
    opened = session.server.open(header[0], fragment)
    if header[0] == CONTENT_TYPE_HANDSHAKE and opened and opened[0] == _HS_SERVER_HELLO:
        return True, "the server began a new handshake (renegotiation accepted)"
    if header[0] == CONTENT_TYPE_ALERT and opened is not None and len(opened) >= 2:
        return False, f"the server refused to renegotiate: {alert_description(opened[1])}"
    return False, "the server did not renegotiate"


@budget.probe
def probe_client_renegotiation(
    host: str, port: int, sni: str = "", timeout: float = DEFAULT_TIMEOUT,
    connect: Optional[Connect] = None, offer: Offer = DEFAULT_OFFER,
) -> RenegotiationResult:
    """Whether the server permits a client-initiated renegotiation on an open connection.

    Completes one handshake, then sends a fresh ClientHello as a protected handshake
    record. A server that answers with a ServerHello renegotiates on demand: a
    denial-of-service surface (CVE-2011-1473), and -- if the first handshake did not
    negotiate RFC 5746 secure renegotiation -- the plaintext-injection hole of
    CVE-2009-3555. A server that refuses answers with an alert or closes. ``tested`` False
    says the first handshake did not complete: the probe did not run, which is never "not
    vulnerable". ``connect`` opens the connection (direct, or a STARTTLS upgrade).
    """
    hello = _client_hello(offer, sni)
    opener: Connect = connect if connect is not None else budget.connect
    try:
        sock = budget.open_connection(opener, (host, port), timeout)
    except OSError as exc:
        return RenegotiationResult(tested=False, detail=f"connection failed: {exc}")
    try:
        session, flight, error = _run_handshake(sock, hello, timeout)
        if error is not None:
            return RenegotiationResult(tested=False, detail=error)
        assert session is not None
        secure = _flight_secure_renegotiation(flight)
        # A server that asks for a client certificate gets an empty one, as in every probe
        # (R12-03): one that requires it ends the handshake, said as that.
        requested = _flight_requests_certificate(flight)
        sock.sendall(_client_flight(session, _EMPTY_CERTIFICATE if requested else None))
        verify_data = session.transcript[-12:]  # our Finished's verify_data (RFC 5746 3.5)
        if not _drain_server_finished(sock, session):
            return RenegotiationResult(tested=False, detail=(
                CLIENT_CERTIFICATE_REQUIRED if requested
                else "the first handshake did not complete"))
        # RFC 5746: a renegotiation hello to a secure-reneg server must carry the previous
        # client verify_data; to a legacy server, an ordinary (empty renegotiation_info) hello.
        reneg = _client_hello(offer, sni, renegotiation_info=verify_data if secure else None)
        with budget.answers_in_silence():
            sock.sendall(session.client.seal(CONTENT_TYPE_HANDSHAKE, reneg[5:]))
            accepted, detail = _classify_renegotiation(sock, session)
        return RenegotiationResult(tested=True, accepted=accepted, secure=secure, detail=detail)
    except OSError as exc:
        return RenegotiationResult(tested=False, detail=f"network error: {exc}")
    finally:
        sock.close()


# --------------------------------------------------------------------------- #
# Finite-field DH parameter strength (Logjam, CVE-2015-4000)
# --------------------------------------------------------------------------- #

def _dhe_suites() -> List[int]:
    """The DHE suites offered to make the server reveal its finite-field prime: the ones the
    enumeration accepted first, then every other one known -- Camellia, ARIA and AES-CCM
    included, so a prime negotiated only with them is measured too (R11-01)."""
    return accepted.suites(lambda name: "_DHE_" in name)


_FFDHE_GROUPS = [0x0100, 0x0101, 0x0102, 0x0103, 0x0104]  # ffdhe2048..ffdhe8192 (RFC 7919)


#: The largest DH prime taken as a measurement (RFC 7919's groups end at 8192 bits).
_MAX_DH_PRIME_BYTES = 2048  # 16384 bits


#: What :func:`probe_dh_parameters` gives for a DHE ServerKeyExchange whose parameters are no
#: Diffie-Hellman group: an answer, measured, and the worst there is (R12-01).
DHE_NOT_A_GROUP = 0


def _dhe_prime_bits(message: bytes) -> int:
    """The bit length of the dh_p in a DHE ServerKeyExchange body, or :data:`DHE_NOT_A_GROUP`
    when the parameters are not a Diffie-Hellman group at all: a prime past 16384 bits, an
    even or too-small "prime", a generator of 0, 1 or p-1 (which pins the shared secret to
    one or two values -- RFC 7919 5.1, NIST SP 800-56A 5.6.2.3), or a body that does not
    hold them. Such a group protects nothing: the server's answer, judged as that."""
    if len(message) < 2:
        return DHE_NOT_A_GROUP
    prime_length = int.from_bytes(message[:2], "big")
    if not 0 < prime_length <= _MAX_DH_PRIME_BYTES or len(message) < 4 + prime_length:
        return DHE_NOT_A_GROUP
    prime = int.from_bytes(message[2 : 2 + prime_length], "big")
    generator_length = int.from_bytes(message[2 + prime_length : 4 + prime_length], "big")
    generator = int.from_bytes(
        message[4 + prime_length : 4 + prime_length + generator_length], "big")
    if prime < 5 or prime % 2 == 0 or generator in (0, 1, prime - 1) or generator >= prime:
        return DHE_NOT_A_GROUP
    return prime.bit_length()


def _dhe_prime_bits_from_flight(flight: bytes) -> Optional[int]:
    position = 0
    while position + 4 <= len(flight):
        length = int.from_bytes(flight[position + 1 : position + 4], "big")
        if flight[position] == _HS_SERVER_KEY_EXCHANGE:
            return _dhe_prime_bits(flight[position + 4 : position + 4 + length])
        position += 4 + length
    return None


@budget.probe
def probe_dh_parameters(
    host: str, port: int, sni: str = "", timeout: float = DEFAULT_TIMEOUT,
    connect: Optional[Connect] = None, offer_ffdhe: bool = True,
) -> Optional[int]:
    """The bit length of the finite-field DH prime a TLS 1.2 server uses for DHE.

    Offers DHE_RSA suites (including the export one) and reads the prime the server sends
    in its ServerKeyExchange -- so a weak or Logjam-class prime (CVE-2015-4000) is caught
    without completing the exchange. ``None`` when the server negotiates no DHE suite, so
    there is no finite-field prime to weigh (an ECDHE-only server is not at issue).
    ``connect`` opens the connection (direct, or a STARTTLS upgrade). ``offer_ffdhe`` False
    leaves the RFC 7919 groups out of the offer: a server that negotiates them (GnuTLS)
    answers a client that offers them with ffdhe2048, and every other client -- the Logjam
    case -- with the prime it was configured with, which may be far smaller."""
    hello = build_client_hello(
        _TLS12, _dhe_suites(), server_name=sni, groups=_FFDHE_GROUPS if offer_ffdhe else [],
        signature_schemes=accepted.SIGNATURE_SCHEMES_OFFERED,
    )
    opener: Connect = connect if connect is not None else budget.connect
    try:
        sock = budget.open_connection(opener, (host, port), timeout)
    except OSError:
        return None
    try:
        sock.settimeout(timeout)
        sock.sendall(hello)
        flight, error = _read_flight(sock)
        if error is not None:
            return None
        return _dhe_prime_bits_from_flight(flight)
    except OSError:
        return None
    finally:
        sock.close()


# --------------------------------------------------------------------------- #
# TLS 1.2 key exchange: which curves and signature schemes the server will use
# --------------------------------------------------------------------------- #

def _ecdhe_suites() -> List[int]:
    """Every ECDHE suite, the accepted ones first, so the probe below reaches whatever the
    server prefers (it only reads the ServerKeyExchange: Camellia, ARIA, AES-CCM too)."""
    return accepted.suites(lambda name: "_ECDHE_" in name)


def _signed_dhe_suites() -> List[int]:
    """Every DHE suite that signs its key exchange (an RSA or a DSA certificate; the
    anonymous ones are ``_DH_anon_``), the accepted ones first: what a TLS 1.2 server without
    ECDHE signs its parameters over."""
    return accepted.suites(lambda name: "_DHE_" in name)
#: The groups a TLS 1.2 ECDHE exchange can use (the named curves of RFC 8422 and RFC 7027).
_EC_GROUPS = [group for group in NAMED_GROUPS
              if group.tls12 and not group.post_quantum and not group.name.startswith("ffdhe")]
_EC_NAMED_CURVE = 3  # ECParameters.curve_type named_curve (RFC 8422 5.4)


def _ecdhe_parameters(message: bytes) -> Optional[Tuple[Optional[int], Optional[int]]]:
    """``(named curve, signature scheme)`` of an ECDHE ServerKeyExchange (RFC 8422 5.4,
    RFC 5246 7.4.3); the scheme is ``None`` for an unsigned (anonymous) exchange."""
    if len(message) < 4 or message[0] != _EC_NAMED_CURVE:
        return None
    curve = int.from_bytes(message[1:3], "big")
    point_end = 4 + message[3]
    if len(message) < point_end + 2:
        return (curve, None)
    return (curve, int.from_bytes(message[point_end:point_end + 2], "big"))


def _dhe_parameters(message: bytes) -> Optional[Tuple[Optional[int], Optional[int]]]:
    """``(None, signature scheme)`` of a DHE ServerKeyExchange: dh_p, dh_g and dh_Ys, each
    with a two-byte length, then the SignatureAndHashAlgorithm (RFC 5246 7.4.3). The group
    has no code (the prime is measured on its own, see :func:`probe_dh_parameters`); the
    scheme is ``None`` for an unsigned exchange. ``None`` for anything that is not one."""
    position = 0
    for _ in range(3):
        if len(message) < position + 2:
            return None
        length = int.from_bytes(message[position:position + 2], "big")
        if length == 0:
            return None
        position += 2 + length
    if len(message) < position:
        return None
    if len(message) < position + 2:
        return (None, None)
    return (None, int.from_bytes(message[position:position + 2], "big"))


def _flight_key_exchange(
    flight: bytes, dhe: bool,
) -> Optional[Tuple[Optional[int], Optional[int]]]:
    position = 0
    while position + 4 <= len(flight):
        length = int.from_bytes(flight[position + 1 : position + 4], "big")
        if flight[position] == _HS_SERVER_KEY_EXCHANGE:
            message = flight[position + 4 : position + 4 + length]
            return _dhe_parameters(message) if dhe else _ecdhe_parameters(message)
        position += 4 + length
    return None


@budget.probe
def _probe_key_exchange(
    host: str, port: int, sni: str, groups: List[int], schemes: List[int], timeout: float,
    connect: Optional[Connect], dhe: bool = False,
) -> Optional[Tuple[Optional[int], Optional[int]]]:
    """One TLS 1.2 ClientHello offering only ``schemes`` and either the ECDHE suites with
    ``groups``, or (``dhe``) the signed DHE suites: the curve (``None`` for DHE) and the
    signature scheme the server's ServerKeyExchange uses, or ``None`` (refused, no such
    suite chosen, or no answer)."""
    hello = build_client_hello(_TLS12, _signed_dhe_suites() if dhe else _ecdhe_suites(),
                               server_name=sni, groups=groups, signature_schemes=schemes)
    opener: Connect = connect if connect is not None else budget.connect
    try:
        sock = budget.open_connection(opener, (host, port), timeout)
    except OSError:
        return None
    try:
        sock.settimeout(timeout)
        sock.sendall(hello)
        flight, error = _read_flight(sock)
        return None if error is not None else _flight_key_exchange(flight, dhe)
    except OSError:
        return None
    finally:
        sock.close()


def enumerate_tls12_key_exchange(
    host: str, port: int, sni: str = "", timeout: float = DEFAULT_TIMEOUT,
    connect: Optional[Connect] = None,
) -> Tuple[List[KeyExchangeGroup], List[str]]:
    """The curves and the signature schemes a TLS 1.2 server accepts for its key exchange.

    TLS 1.3 negotiates both in the clear and has its own enumeration; a TLS 1.2 server
    reveals them in the ServerKeyExchange. One handshake per curve, offering only that
    curve (the server answers with it or refuses), then one per signature scheme, offering
    only that scheme with every curve -- so a server that signs with SHA-1, or picks
    secp192r1 for a client that offers it, is seen doing so instead of left unmeasured.
    A server with no curve the tool knows signs its DHE parameters just the same (RFC 5246
    7.4.3): its schemes are then asked over the signed DHE suites (R3-01), one handshake to
    see that it has any and one per scheme. An empty list of schemes is what the scanner
    reports as not measured.
    """
    every_scheme = list(SIGNATURE_SCHEMES)
    groups: List[KeyExchangeGroup] = []
    for group in _EC_GROUPS:
        answer = _probe_key_exchange(host, port, sni, [group.code], every_scheme, timeout,
                                     connect)
        if answer is not None and answer[0] == group.code:
            groups.append(KeyExchangeGroup(name=group.name, id=group.code, bits=group.bits,
                                           protocols=["tls1_2"]))
    offered = [group.id for group in groups if group.id is not None]
    dhe = not offered
    if dhe and _probe_key_exchange(host, port, sni, [], every_scheme, timeout, connect,
                                   dhe=True) is None:
        return groups, []
    schemes: List[str] = []
    for code, name in SIGNATURE_SCHEMES.items():
        answer = _probe_key_exchange(host, port, sni, offered, [code], timeout, connect,
                                     dhe=dhe)
        if answer is not None and answer[1] == code:
            schemes.append(name)
    return groups, schemes


#: SHA-1 signature schemes: TLS 1.2's default (RFC 5246 7.4.1.4.1), which a server may only use
#: because a client asked for nothing else.
SHA1_SCHEMES = frozenset({"rsa_pkcs1_sha1", "ecdsa_sha1"})
_SCHEME_CODES = {name: code for code, name in SIGNATURE_SCHEMES.items()}
#: What a current TLS 1.2 client offers, in its order: ECDSA, then RSA-PSS, then PKCS#1 v1.5,
#: each with SHA-2, and SHA-1 last (as clients that still accept it put it). The server signs
#: with the first of these it can use, so the order is the client's, not ours to choose.
_USUAL_SCHEMES = [_SCHEME_CODES[name] for name in (
    "ecdsa_secp256r1_sha256", "ecdsa_secp384r1_sha384", "ecdsa_secp521r1_sha512",
    "rsa_pss_rsae_sha256", "rsa_pss_rsae_sha384", "rsa_pss_rsae_sha512",
    "rsa_pkcs1_sha256", "rsa_pkcs1_sha384", "rsa_pkcs1_sha512", "ecdsa_sha1", "rsa_pkcs1_sha1",
)]
#: Each SHA-1 scheme and the prefix of the SHA-2 schemes of its key family.
_SHA1_FAMILIES = (("rsa_pkcs1_sha1", "rsa_"), ("ecdsa_sha1", "ecdsa_secp"))
_SHA2_SUFFIXES = ("sha256", "sha384", "sha512")


def tls12_signature_choice(
    host: str, port: int, groups: List[int], sni: str = "", timeout: float = DEFAULT_TIMEOUT,
    connect: Optional[Connect] = None,
) -> Optional[str]:
    """The signature scheme a TLS 1.2 server signs its ServerKeyExchange with when the client
    offers the usual list (SHA-2 first, SHA-1 last), or ``None`` when it did not say. Choosing
    SHA-1 there is the server's preference; signing with SHA-1 only for a client that offers
    nothing else is what RFC 5246 7.4.1.4.1 allows, and a different, lesser thing. ``groups``
    are the ECDHE curves the server accepts; none asks over its DHE suites."""
    answer = _probe_key_exchange(host, port, sni, groups, _USUAL_SCHEMES, timeout, connect,
                                 dhe=not groups)
    if answer is None or answer[1] is None:
        return None
    return SIGNATURE_SCHEMES.get(answer[1])


def tls12_sha1_preference(
    host: str, port: int, groups: List[int], accepted: List[str], sni: str = "",
    timeout: float = DEFAULT_TIMEOUT, connect: Optional[Connect] = None,
) -> Optional[str]:
    """The SHA-2 scheme a TLS 1.2 server passes over for SHA-1, or ``None`` when it never does.

    The usual offer puts ECDSA and RSA-PSS first, and a server that orders the schemes by its
    own preference (OpenSSL with the server's cipher order) may answer it with PSS while it
    answers a client without PSS -- OpenSSL 1.0.2, an old Java -- with SHA-1, though SHA-256
    was offered first (R3-02). So each SHA-2 scheme the server ``accepted`` is offered with the
    SHA-1 scheme of its key family, SHA-2 first: choosing SHA-1 there is preferring it, not
    signing with it only for a client that offers nothing else."""
    for sha1, prefix in _SHA1_FAMILIES:
        if sha1 not in accepted:
            continue
        for name in accepted:
            if not (name.startswith(prefix) and name.endswith(_SHA2_SUFFIXES)):
                continue
            answer = _probe_key_exchange(
                host, port, sni, groups, [_SCHEME_CODES[name], _SCHEME_CODES[sha1]], timeout,
                connect, dhe=not groups)
            if answer is not None and answer[1] == _SCHEME_CODES[sha1]:
                return name
    return None
