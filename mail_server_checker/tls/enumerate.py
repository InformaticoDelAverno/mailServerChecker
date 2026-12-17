"""Enumerating what a server offers: which protocol versions, which suites.

The method is the one every scanner uses and none can avoid: a ServerHello
names one cipher suite, so to learn the whole set you offer everything, note the
choice, drop it, and ask again until the server runs out of things it likes and
sends a handshake_failure. The order the choices come back in is the server's
own preference, which is worth as much as the set itself.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .. import budget
from ..models import CipherSuite, ProtocolSupport
from .constants import (
    FALLBACK_CIPHER_SUITES,
    LEGACY_CIPHER_SUITES,
    PROTOCOL_VERSIONS,
    SIGNATURE_SCHEMES,
    TLS13_CIPHER_SUITES,
    ProtocolVersionSpec,
    cipher_suite_name,
)
from .messages import build_client_hello
from .probe import DEFAULT_TIMEOUT, Connect, ProbeResult, send_client_hello

_X25519_CODE = 0x001D
#: Groups offered on every probe: x25519, secp256r1/384r1/521r1, ffdhe2048/3072 and x448 (a
#: server whose only group is x448 otherwise refuses every hello and reads as offering no TLS).
#: Written as codes rather than looked up, so there is no "unknown group" arm
#: that never runs to leave a branch uncovered.
_DEFAULT_GROUP_CODES = [0x001D, 0x0017, 0x0018, 0x0019, 0x0100, 0x0101, 0x001E]
#: On a TLS 1.3 probe, ML-KEM-1024 too, last and without a share: a server that takes nothing
#: else (CNSA 2.0) answers with a HelloRetryRequest naming it -- an answer, so its versions and
#: suites are measured -- where a list without it drew only a handshake_failure.
#: The Brainpool curves of RFC 8734 too, for the same reason: they are TLS 1.3's own code points.
_TLS13_GROUP_CODES = [*_DEFAULT_GROUP_CODES, 0x0202, 0x001F, 0x0020, 0x0021]
#: On a probe below TLS 1.3, the Brainpool curves of RFC 7027 too, last: a TLS 1.2 server whose
#: only curve is Brainpool otherwise refuses every hello, and reads as offering no TLS at all
#: (R4-05). TLS 1.3 does not negotiate these code points (RFC 8446 4.2.7).
_TLS12_GROUP_CODES = [*_DEFAULT_GROUP_CODES, 0x001A, 0x001B, 0x001C]
_ALL_SIGNATURE_SCHEMES = list(SIGNATURE_SCHEMES)


@dataclass
class EnumerationResult:
    """The protocol and cipher findings for one endpoint."""

    protocols: List[ProtocolSupport] = field(default_factory=list)
    cipher_suites: List[CipherSuite] = field(default_factory=list)
    reachable: bool = False
    error: Optional[str] = None


def _cipher_ids_for(version: ProtocolVersionSpec) -> List[int]:
    return list(TLS13_CIPHER_SUITES) if version.is_tls13 else list(LEGACY_CIPHER_SUITES)


def _probe(
    host: str,
    port: int,
    sni: str,
    version: ProtocolVersionSpec,
    cipher_ids: List[int],
    timeout: float,
    connect: Optional[Connect] = None,
) -> ProbeResult:
    key_share = (_X25519_CODE, os.urandom(32)) if version.is_tls13 else None
    hello = build_client_hello(
        version,
        cipher_ids,
        server_name=sni,
        groups=_TLS13_GROUP_CODES if version.is_tls13 else _TLS12_GROUP_CODES,
        signature_schemes=_ALL_SIGNATURE_SCHEMES,
        key_share=key_share,
    )
    # A server may refuse a version or a cipher-suite set by resetting (budget.resets_may_refuse)
    return send_client_hello(host, port, hello, timeout, connect=connect, resets_refuse=True)


def _walk(
    host: str, port: int, sni: str, version: ProtocolVersionSpec, remaining: List[int],
    timeout: float, connect: Optional[Connect],
) -> Tuple[List[int], bool, Optional[str], bool]:
    """Offer ``remaining`` to one version until the server takes none of what is left:
    ``(cipher_ids_in_server_order, reached, error, refused)`` -- ``refused`` when it ended on a
    handshake_failure or insufficient_security alert (no suite in common)."""
    remaining = list(remaining)
    chosen: List[int] = []
    reached = False
    error: Optional[str] = None
    refused = False

    # Each turn either removes one suite from ``remaining`` or breaks, so the
    # loop ends when the server likes nothing left (it exits here) or refuses
    # (it breaks) -- never spins.
    while remaining:
        result = _probe(host, port, sni, version, remaining, timeout, connect=connect)
        server_hello = result.server_hello
        if server_hello is None:
            if result.alert is None:
                error = result.error  # a network or parse failure, not a refusal
            else:
                reached = True  # an alert is still a response
                refused = result.alert[1] in (40, 71)
            break
        reached = True
        if server_hello.negotiated_version != version.code:
            break  # the server negotiated a different version: not this one
        suite = server_hello.cipher_suite
        if suite not in remaining:
            break  # the server picked something it was not offered; do not loop
        chosen.append(suite)
        remaining.remove(suite)
    return chosen, reached, error, refused


def _fallback_for(version: ProtocolVersionSpec) -> List[int]:
    """The suites outside the catalogue that ``version`` can negotiate: every one in TLS 1.2,
    the CBC ones with SHA-1 (Camellia) in TLS 1.0 and 1.1; none in TLS 1.3 or SSL 3.0."""
    if version.id == "tls1_2":
        return list(FALLBACK_CIPHER_SUITES)
    if version.id in ("tls1_0", "tls1_1"):
        return [code for code, name in FALLBACK_CIPHER_SUITES.items()
                if name.endswith("_CBC_SHA")]
    return []


def _enumerate_version(
    host: str,
    port: int,
    sni: str,
    version: ProtocolVersionSpec,
    timeout: float,
    connect: Optional[Connect] = None,
) -> Tuple[List[int], bool, Optional[str], bool]:
    """Return ``(cipher_ids_in_server_order, reached, error, refused)`` for one version.

    After the catalogue, the suites outside it (Camellia, ARIA, AES-CCM) are asked too
    whenever the version was answered -- taken next to a modern suite, a static-RSA Camellia
    with SHA-1 is as weak as the AES one (R10-02), and taken alone it is what says the version
    is spoken at all (R9-04, R10-03). ``refused``: answered, and nothing taken but a refusal."""
    chosen, reached, error, refused = _walk(
        host, port, sni, version, _cipher_ids_for(version), timeout, connect)
    fallback = _fallback_for(version)
    if fallback and error is None and (chosen or refused):
        more, more_reached, error, refused = _walk(
            host, port, sni, version, fallback, timeout, connect)
        chosen += more
        reached = reached or more_reached
    return chosen, reached, error, refused and not chosen


def enumerate_endpoint(
    host: str,
    port: int,
    sni: str = "",
    timeout: float = DEFAULT_TIMEOUT,
    connect: Optional[Connect] = None,
) -> EnumerationResult:
    """Enumerate protocol versions and cipher suites for one endpoint.

    ``connect`` is threaded to every probe so the whole enumeration can run over
    an in-place upgrade (STARTTLS) as easily as over a direct TLS port.
    """
    protocols: List[ProtocolSupport] = []
    cipher_map: Dict[int, CipherSuite] = {}
    reachable = False
    first_error: Optional[str] = None
    refusals: List[bool] = []

    for version in PROTOCOL_VERSIONS:
        chosen, reached, error, refused = _enumerate_version(
            host, port, sni, version, timeout, connect=connect
        )
        refusals.append(refused)
        reachable = reachable or reached
        if error is not None and first_error is None:
            first_error = error
        protocols.append(
            ProtocolSupport(name=version.name, id=version.id, supported=bool(chosen), error=error)
        )
        for suite_id in chosen:
            suite = cipher_map.get(suite_id)
            if suite is None:
                suite = CipherSuite(name=cipher_suite_name(suite_id), id=f"0x{suite_id:04X}")
                cipher_map[suite_id] = suite
            suite.protocols.append(version.id)

    if reachable and not cipher_map and any(refusals):
        # Answered, but every version refused every suite this tool knows how to name: the
        # versions are not "none", they are not measured (R10-03).
        budget.note_failure(budget.UNSUPPORTED)
    error = None if reachable else (first_error or "no TLS response on any version")
    return EnumerationResult(
        protocols=protocols,
        cipher_suites=list(cipher_map.values()),
        reachable=reachable,
        error=error,
    )
