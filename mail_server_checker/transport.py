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

from . import budget, imap, inside_tls, managesieve, pop3, smtp
from .inside_tls import InsideTls
from .models import KeyExchangeGroup, PostQuantumStatus, TlsFeatures
from .pki.certificates import retrieve_certificate_chain
from .starttls import DEFAULT_TIMEOUT, StartTlsResult
from .tls import accepted
from .tls.constants import SIGNATURE_SCHEMES
from .tls.enumerate import EnumerationResult, enumerate_endpoint
from .tls.features import (
    detect_cipher_preference,
    detect_downgrade_protection,
    detect_encrypt_then_mac,
    detect_extended_master_secret,
    detect_fallback_scsv,
    detect_grease_tolerance,
    detect_secure_renegotiation,
    detect_session_resumption,
    detect_tls_compression,
)
from .tls.groups import enumerate_groups
from .tls.probe import CLIENT_CERTIFICATE_REQUIRED, Connect
from .tls.signatures import enumerate_signature_algorithms
from .tls.sslv2 import Sslv2Result, probe_sslv2
from .tls.tls12 import (
    enumerate_tls12_key_exchange,
    probe_dh_parameters,
    probe_ocsp_stapling,
    tls12_sha1_preference,
    tls12_signature_choice,
)
from .tls.tls12 import probe_client_certificate as _probe_client_cert_tls12
from .tls.tls13 import probe_client_certificate as _probe_client_cert_tls13
from .tls.tls13 import probe_early_data as _probe_early_data
from .tls.tls13 import retrieve_tls13_certificate

#: The STARTTLS negotiator for each protocol.
_NEGOTIATORS: Dict[str, Callable[..., StartTlsResult]] = {
    "smtp": smtp.negotiate_starttls,
    "imap": imap.negotiate_starttls,
    "pop3": pop3.negotiate_starttls,
    "managesieve": managesieve.negotiate_starttls,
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
    post_quantum: bool = False,
    group: Optional[int] = None,
) -> Tuple[List[str], Optional[str]]:
    """The TLS 1.3 signature schemes a mail service's certificate key will sign with
    (``post_quantum``: over an ML-KEM-1024 share, for a server with no other group;
    ``group``: over that group alone, for a server that takes none of the default ones)."""
    connect = None if implicit_tls else starttls_connector(protocol)
    return enumerate_signature_algorithms(host, port, sni=sni, timeout=timeout, connect=connect,
                                          post_quantum=post_quantum, group=group)


def enumerate_tls12_key_exchange_service(
    host: str, port: int, protocol: str, implicit_tls: bool, sni: str = "",
    timeout: float = DEFAULT_TIMEOUT,
) -> Tuple[List[KeyExchangeGroup], List[str]]:
    """The ECDHE curves and signature schemes a TLS 1.2 mail service accepts (the schemes over
    DHE when it has no ECDHE)."""
    connect = None if implicit_tls else starttls_connector(protocol)
    return enumerate_tls12_key_exchange(host, port, sni=sni, timeout=timeout, connect=connect)


def tls12_signature_choice_service(
    host: str, port: int, protocol: str, implicit_tls: bool, groups: List[int], sni: str = "",
    timeout: float = DEFAULT_TIMEOUT,
) -> Optional[str]:
    """The scheme a TLS 1.2 mail service signs with for a usual client offer (see
    :func:`tls12.tls12_signature_choice`)."""
    connect = None if implicit_tls else starttls_connector(protocol)
    return tls12_signature_choice(host, port, groups, sni=sni, timeout=timeout, connect=connect)


def tls12_sha1_preference_service(
    host: str, port: int, protocol: str, implicit_tls: bool, groups: List[int],
    accepted: List[str], sni: str = "", timeout: float = DEFAULT_TIMEOUT,
) -> Optional[str]:
    """The SHA-2 scheme a TLS 1.2 mail service passes over for SHA-1, if any (see
    :func:`tls12.tls12_sha1_preference`)."""
    connect = None if implicit_tls else starttls_connector(protocol)
    return tls12_sha1_preference(host, port, groups, accepted, sni=sni, timeout=timeout,
                                 connect=connect)


def dhe_prime_bits(
    host: str, port: int, protocol: str, implicit_tls: bool, sni: str = "",
    timeout: float = DEFAULT_TIMEOUT,
) -> Optional[int]:
    """The size of the smallest finite-field DH prime a TLS 1.2 mail service uses for DHE --
    an ordinary handshake, so it is measured on every scan, not only with ``--active``. Asked
    twice, offering the RFC 7919 groups and not: a server that negotiates them gives the
    clients that do not offer them its configured prime, and that is the one at risk."""
    connect = None if implicit_tls else starttls_connector(protocol)
    sizes = [probe_dh_parameters(host, port, sni=sni, timeout=timeout, connect=connect,
                                 offer_ffdhe=offer) for offer in (False, True)]
    measured = [bits for bits in sizes if bits is not None]
    return min(measured) if measured else None


def retrieve_certificate(
    host: str,
    port: int,
    protocol: str,
    implicit_tls: bool,
    sni: str = "",
    timeout: float = DEFAULT_TIMEOUT,
    tls13_group: Optional[int] = None,
) -> Tuple[List[bytes], Optional[str]]:
    """Fetch the DER certificate chain a mail service presents.

    Like :func:`enumerate_service`, ``implicit_tls`` picks the transport: a direct
    TLS 1.2 handshake when true, the same handshake over the ``protocol`` STARTTLS
    upgrade when false. A service that refuses TLS 1.2 (TLS 1.3 only) is asked again with
    a TLS 1.3 handshake, whose encrypted flight is decrypted for the chain: otherwise its
    certificate would never be judged and could not lower the grade. Returns
    ``(chain_ders_leaf_first, error)`` -- the TLS 1.2 error when neither handshake gave one.
    ``tls13_group`` is a group the TLS 1.3 handshake offers alone when the default ones are
    refused (see :func:`tls13.retrieve_tls13_certificate`).
    """
    connect = None if implicit_tls else starttls_connector(protocol)
    ders, error = retrieve_certificate_chain(host, port, sni=sni, timeout=timeout,
                                             connect=connect)
    if ders:
        return ders, error
    ders13, _stapled, error13 = retrieve_tls13_certificate(
        host, port, sni=sni, timeout=timeout, connect=connect, group=tls13_group)
    if ders13 and error13 is None:
        return ders13, None
    if error is not None and "protocol_version" in error and error13 is not None:
        return ders, error13  # a TLS 1.3-only service: what went wrong is the 1.3 attempt
    return ders, error


#: The TLS 1.3 signature schemes of each family of certificate key: offering only one family
#: steers a server that holds several certificates (Postfix ``smtpd_tls_eccert_file``, Dovecot
#: ``ssl_alt_cert``) to the one of that family (RFC 8446 4.4.2.2).
_TLS13_KEY_FAMILIES = tuple(
    [code for code, name in SIGNATURE_SCHEMES.items() if name.startswith(prefixes)]
    for prefixes in (("ecdsa_secp",), ("ed25519", "ed448"), ("rsa_pss_",), ("mldsa",))
)
#: The markers of each TLS 1.2 key family: the suite names the key that authenticates it.
_TLS12_KEY_MARKERS = ("_ECDSA_", "_RSA_", "_DSS_")


def _tls12_key_families() -> List[List[int]]:
    """The TLS 1.2 cipher suites of each family, the accepted ones first."""
    return [accepted.suites(lambda name, marker=marker: marker in name)  # type: ignore[misc]
            for marker in _TLS12_KEY_MARKERS]


def retrieve_alternate_certificates(
    host: str, port: int, protocol: str, implicit_tls: bool, served: List[bytes],
    supports_tls13: bool, supports_tls12: bool, sni: str = "",
    timeout: float = DEFAULT_TIMEOUT,
) -> List[List[bytes]]:
    """The other certificate chains the service serves to clients that ask for another key
    family, leaf-first, each once and none with the ``served`` leaf.

    A server with an RSA and an ECDSA certificate gives each client the one its offer
    allows: a client limited to RSA gets the RSA one, however weak, while the default
    handshake sees the ECDSA one. So each family is asked for alone -- in TLS 1.3 by its
    signature schemes, in TLS 1.2 by its cipher suites -- and every distinct chain is judged.
    A family the server has no certificate for is refused (an answer); a failure of the
    network is recorded by the budget, as for every probe."""
    connect = None if implicit_tls else starttls_connector(protocol)
    leaves = {served[0]} if served else set()
    chains: List[List[bytes]] = []

    def keep(ders: List[bytes]) -> None:
        if ders and ders[0] not in leaves:
            leaves.add(ders[0])
            chains.append(ders)

    if supports_tls13:
        for schemes in _TLS13_KEY_FAMILIES:
            ders13, _stapled, error13 = retrieve_tls13_certificate(
                host, port, sni=sni, timeout=timeout, signature_schemes=schemes,
                connect=connect)
            if error13 is None:
                keep(ders13)
    if supports_tls12:
        for suites in _tls12_key_families():
            ders12, _error = retrieve_certificate_chain(
                host, port, sni=sni, timeout=timeout, cipher_suites=suites, connect=connect)
            keep(ders12)
    return chains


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
    if not supports_tls13:
        return probe_ocsp_stapling(host, port, sni=sni, timeout=timeout, connect=connect)
    _ders, stapled, error = retrieve_tls13_certificate(host, port, sni, timeout,
                                                       connect=connect)
    with budget.phase("revocation"):
        not_completed(error)
    if error is not None:
        return None, None
    return stapled is not None, stapled


def not_completed(error: Optional[str]) -> None:
    """A TLS 1.3 probe of a service that speaks TLS 1.3 did not complete its handshake: what
    it measures is not measured (the current phase), with that cause -- never "undetermined"
    in a scan that reads complete (R8-01). A failure of the network is the budget's, already
    recorded."""
    if error == CLIENT_CERTIFICATE_REQUIRED:
        budget.note_failure(budget.CLIENT_CERTIFICATE)
    elif error is not None and not error.startswith(("connection failed", "network error")):
        budget.note_failure(budget.UNSUPPORTED)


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
    requested, required, error = probe(host, port, sni=sni, timeout=timeout, connect=connect)
    not_completed(error)  # either version: one that did not complete is not measured (R9)
    return requested, required


def detect_early_data(
    host: str,
    port: int,
    protocol: str,
    implicit_tls: bool,
    supports_tls13: bool,
    sni: str = "",
    timeout: float = DEFAULT_TIMEOUT,
    post_quantum: bool = False,
) -> Optional[bool]:
    """Whether the service offers TLS 1.3 0-RTT early data -- a replay surface (RFC 8446 8) --
    probed over its own transport (``post_quantum``: over ML-KEM-1024, for a server with no
    other group). ``None`` when the service has no TLS 1.3 to offer it with."""
    if not supports_tls13:
        return None
    connect = None if implicit_tls else starttls_connector(protocol)
    offered, error = _probe_early_data(host, port, sni=sni, timeout=timeout, connect=connect,
                                       post_quantum=post_quantum)
    not_completed(error)
    return offered


def read_inside_tls(
    host: str, port: int, protocol: str, implicit_tls: bool, sni: str = "",
    timeout: float = DEFAULT_TIMEOUT,
) -> Tuple[Optional[InsideTls], Optional[str]]:
    """What the service announces inside TLS (its SASL mechanisms), over its own transport,
    and why it could not be read (see :func:`inside_tls.read_inside_tls`)."""
    connect = None if implicit_tls else starttls_connector(protocol)
    return inside_tls.read_inside_tls(host, port, protocol, sni=sni, timeout=timeout,
                                      connect=connect)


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
