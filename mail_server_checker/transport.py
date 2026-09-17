"""Reaching TLS on a mail service, whether it upgrades in place or starts encrypted.

A mail service reaches TLS one of two ways: implicit TLS from the first byte
(465/993/995, RFC 8314), or an in-place STARTTLS upgrade after a short plaintext
dialogue (25/587 SMTP, 143 IMAP, 110 POP3). This module hides that difference
behind a *connector* -- the ``(address, timeout) -> socket`` seam the ported
``tls`` engine already takes -- so the same version/suite enumeration runs
unchanged either way: for implicit TLS it connects directly; for STARTTLS it
drives the ``smtp``/``imap``/``pop3`` dialogue first and hands back the upgraded
socket, so each probe re-opens the connection and re-negotiates, exactly as a
real STARTTLS scan must.
"""

from __future__ import annotations

import socket
from typing import Callable, Dict, List, Optional, Tuple

from . import imap, pop3, smtp
from .models import KeyExchangeGroup, PostQuantumStatus, TlsFeatures
from .pki.certificates import retrieve_certificate_chain
from .starttls import DEFAULT_TIMEOUT, StartTlsResult
from .tls.enumerate import EnumerationResult, enumerate_endpoint
from .tls.features import (
    detect_cipher_preference,
    detect_downgrade_protection,
    detect_encrypt_then_mac,
    detect_extended_master_secret,
    detect_fallback_scsv,
    detect_grease_tolerance,
    detect_ocsp_stapling,
    detect_secure_renegotiation,
    detect_session_resumption,
    detect_tls_compression,
)
from .tls.groups import enumerate_groups
from .tls.probe import Connect
from .tls.signatures import enumerate_signature_algorithms
from .tls.sslv2 import Sslv2Result, probe_sslv2
from .tls.tls12 import probe_client_certificate as _probe_client_cert_tls12
from .tls.tls12 import probe_ocsp_stapling
from .tls.tls13 import probe_client_certificate as _probe_client_cert_tls13
from .tls.tls13 import probe_early_data as _probe_early_data

#: The STARTTLS negotiator for each protocol.
_NEGOTIATORS: Dict[str, Callable[..., StartTlsResult]] = {
    "smtp": smtp.negotiate_starttls,
    "imap": imap.negotiate_starttls,
    "pop3": pop3.negotiate_starttls,
}


def starttls_connector(protocol: str) -> Connect:
    """A connector that opens a connection and drives the ``protocol`` STARTTLS upgrade.

    The returned callable opens a fresh connection each time it is called (one per
    probe), runs the plaintext dialogue up to STARTTLS, and returns the upgraded
    socket. It raises ``OSError`` when the upgrade is unavailable, so the ``tls``
    probe layer turns that into an ordinary unreachable result, never an exception.
    """
    negotiator = _NEGOTIATORS[protocol]

    def connect(address: Tuple[str, int], timeout: float) -> socket.socket:
        host, port = address
        result = negotiator(host, port, timeout=timeout)
        if result.sock is None:
            raise OSError(result.error or "STARTTLS not offered")
        return result.sock

    return connect


def negotiate(
    protocol: str, host: str, port: int, timeout: float = DEFAULT_TIMEOUT
) -> StartTlsResult:
    """Drive the ``protocol`` STARTTLS dialogue once, for the banner, capabilities and
    whether the upgrade is advertised and accepted. The socket it returns (on success)
    is closed by the caller; the enumeration re-opens its own connections."""
    return _NEGOTIATORS[protocol](host, port, timeout=timeout)


def enumerate_service(
    host: str,
    port: int,
    protocol: str,
    implicit_tls: bool,
    sni: str = "",
    timeout: float = DEFAULT_TIMEOUT,
) -> EnumerationResult:
    """Enumerate the TLS versions and cipher suites a mail service offers.

    ``implicit_tls`` picks the transport: a direct TLS connection when true, the
    ``protocol`` STARTTLS upgrade when false. ``sni`` is the name sent in the TLS
    ClientHello -- the mail host's own name, so a virtual-hosting server presents
    the right certificate.
    """
    connect = None if implicit_tls else starttls_connector(protocol)
    return enumerate_endpoint(host, port, sni=sni, timeout=timeout, connect=connect)


def enumerate_groups_service(
    host: str,
    port: int,
    protocol: str,
    implicit_tls: bool,
    sni: str = "",
    timeout: float = DEFAULT_TIMEOUT,
) -> Tuple[List[KeyExchangeGroup], PostQuantumStatus, Optional[str]]:
    """The TLS 1.3 key-exchange groups a mail service offers, and its PQ stance."""
    connect = None if implicit_tls else starttls_connector(protocol)
    return enumerate_groups(host, port, sni=sni, timeout=timeout, connect=connect)


def enumerate_signatures_service(
    host: str,
    port: int,
    protocol: str,
    implicit_tls: bool,
    sni: str = "",
    timeout: float = DEFAULT_TIMEOUT,
) -> Tuple[List[str], Optional[str]]:
    """The TLS 1.3 signature schemes a mail service's certificate key will sign with."""
    connect = None if implicit_tls else starttls_connector(protocol)
    return enumerate_signature_algorithms(host, port, sni=sni, timeout=timeout, connect=connect)


def retrieve_certificate(
    host: str,
    port: int,
    protocol: str,
    implicit_tls: bool,
    sni: str = "",
    timeout: float = DEFAULT_TIMEOUT,
) -> Tuple[List[bytes], Optional[str]]:
    """Fetch the DER certificate chain a mail service presents.

    Like :func:`enumerate_service`, ``implicit_tls`` picks the transport: a direct
    TLS 1.2 handshake when true, the same handshake over the ``protocol`` STARTTLS
    upgrade when false. Returns ``(chain_ders_leaf_first, error)``.
    """
    connect = None if implicit_tls else starttls_connector(protocol)
    return retrieve_certificate_chain(host, port, sni=sni, timeout=timeout, connect=connect)


def detect_ocsp_staple(
    host: str,
    port: int,
    protocol: str,
    implicit_tls: bool,
    supports_tls13: bool,
    sni: str = "",
    timeout: float = DEFAULT_TIMEOUT,
) -> Tuple[Optional[bool], Optional[bytes]]:
    """Whether the service staples an OCSP response, and the response, over its transport.

    A TLS 1.3 server encrypts its flight, so the staple is read from the decrypted
    CertificateEntry; a 1.2 server sends it in the clear as a CertificateStatus message.
    ``implicit_tls`` picks a direct handshake or the STARTTLS upgrade, so the staple is
    seen on a mail port behind STARTTLS, not only an implicit-TLS one. Returns
    ``(stapled, response)`` -- the DER response is what a caller verifies.
    """
    connect = None if implicit_tls else starttls_connector(protocol)
    probe = detect_ocsp_stapling if supports_tls13 else probe_ocsp_stapling
    return probe(host, port, sni=sni, timeout=timeout, connect=connect)


def detect_client_certificate(
    host: str,
    port: int,
    protocol: str,
    implicit_tls: bool,
    supports_tls13: bool,
    sni: str = "",
    timeout: float = DEFAULT_TIMEOUT,
) -> Tuple[Optional[bool], Optional[bool]]:
    """Whether the service asks for a client certificate (mutual TLS), and whether it requires
    one, probed over its own transport (STARTTLS upgrade included). Returns
    ``(requested, required)`` -- a mail submission service (587) may require a client
    certificate for authentication; most exchangers ask for none.
    """
    connect = None if implicit_tls else starttls_connector(protocol)
    probe = _probe_client_cert_tls13 if supports_tls13 else _probe_client_cert_tls12
    requested, required, _error = probe(host, port, sni=sni, timeout=timeout, connect=connect)
    return requested, required


def detect_early_data(
    host: str,
    port: int,
    protocol: str,
    implicit_tls: bool,
    supports_tls13: bool,
    sni: str = "",
    timeout: float = DEFAULT_TIMEOUT,
) -> Optional[bool]:
    """Whether the service offers TLS 1.3 0-RTT early data -- a replay surface (RFC 8446 8) --
    probed over its own transport. ``None`` when the service has no TLS 1.3 to offer it with."""
    if not supports_tls13:
        return None
    connect = None if implicit_tls else starttls_connector(protocol)
    return _probe_early_data(host, port, sni=sni, timeout=timeout, connect=connect)[0]


def detect_sslv2(
    host: str, port: int, protocol: str, implicit_tls: bool, timeout: float = DEFAULT_TIMEOUT
) -> Sslv2Result:
    """Whether the service speaks SSL 2.0 (the DROWN precondition), probed over its own
    transport -- SSL 2.0 uses its own framing, so it is not covered by version enumeration."""
    connect = None if implicit_tls else starttls_connector(protocol)
    return probe_sslv2(host, port, timeout=timeout, connect=connect)


def detect_features(
    host: str,
    port: int,
    protocol: str,
    implicit_tls: bool,
    supported_ids: List[str],
    sni: str = "",
    timeout: float = DEFAULT_TIMEOUT,
) -> TlsFeatures:
    """The handshake-level TLS features of one service, each probed over its own transport.

    ``supported_ids`` are the protocol-version ids the service was found to support, needed
    by the fallback-SCSV and downgrade-sentinel checks. Every probe drives the STARTTLS
    upgrade when the port is not implicit TLS, so the features hold for a 25/587 service too.
    OCSP stapling is captured separately (:func:`detect_ocsp_staple`, which also returns the
    response to verify) and folded in by the scanner.
    """
    connect = None if implicit_tls else starttls_connector(protocol)
    resumption_id, resumption_ticket = detect_session_resumption(
        host, port, sni, timeout, connect=connect)
    return TlsFeatures(
        secure_renegotiation=detect_secure_renegotiation(host, port, sni, timeout, connect=connect),
        extended_master_secret=detect_extended_master_secret(
            host, port, sni, timeout, connect=connect),
        encrypt_then_mac=detect_encrypt_then_mac(host, port, sni, timeout, connect=connect),
        fallback_scsv=detect_fallback_scsv(
            host, port, supported_ids, sni, timeout, connect=connect),
        downgrade_sentinel=detect_downgrade_protection(
            host, port, supported_ids, sni, timeout, connect=connect),
        enforces_cipher_preference=detect_cipher_preference(
            host, port, sni, timeout, connect=connect),
        session_resumption_id=resumption_id,
        session_resumption_ticket=resumption_ticket,
        grease_tolerant=detect_grease_tolerance(host, port, sni, timeout, connect=connect),
        compression=detect_tls_compression(host, port, sni, timeout, connect=connect),
    )
