"""Enumerating which TLS 1.3 signature schemes a server will sign with.

One scheme at a time: offer only that scheme, with a real key share so the server
would complete rather than ask to retry, and read the answer. A handshake_failure means
it cannot sign with it; a ServerHello is then confirmed by decrypting the flight and
reading the scheme of its CertificateVerify, because some stacks (rustls, the JVM's JSSE)
answer a ServerHello for any scheme and fail, or sign with another, only afterwards --
taking the bare ServerHello as proof listed MD5 and SHA-1 schemes they never use. The
set that comes back is what the server would put in its CertificateVerify -- and shows,
for instance, whether it still accepts the legacy PKCS#1 schemes that TLS 1.3 was meant
to retire.
"""

from __future__ import annotations

from typing import List, Optional, Tuple

from .constants import PROTOCOL_VERSIONS, TLS13_CIPHER_SUITES, TLS13_SIGNATURE_SCHEMES
from .messages import build_client_hello
from .probe import DEFAULT_TIMEOUT, Connect, ProbeResult, send_client_hello
from .tls13 import KeyMaterial, _keys_for, signs_with

_TLS13 = PROTOCOL_VERSIONS[0]
_TLS13_CIPHER_IDS = list(TLS13_CIPHER_SUITES)
_TLS13_VERSION_CODE = 0x0304
_MLKEM1024 = 0x0202


def _probe(
    host: str,
    port: int,
    sni: str,
    scheme: int,
    timeout: float,
    connect: Optional[Connect] = None,
    keys: Optional[KeyMaterial] = None,
    group: Optional[int] = None,
) -> ProbeResult:
    # X25519, P-256 and P-384 with a share each, as every 1.3 probe: a server without X25519
    # (only P-256 for FIPS, only P-384 for CNSA 1.0) still finds a common group (R6-02); or
    # the one ``group`` the server was measured to take, alone (R7-03).
    (_privates, shares), groups = _keys_for(group, keys)
    hello = build_client_hello(
        _TLS13,
        _TLS13_CIPHER_IDS,
        server_name=sni,
        groups=groups,
        signature_schemes=[scheme],
        key_shares=shares,
    )
    return send_client_hello(host, port, hello, timeout, connect=connect)


def enumerate_signature_algorithms(
    host: str,
    port: int,
    sni: str = "",
    timeout: float = DEFAULT_TIMEOUT,
    connect: Optional[Connect] = None,
    post_quantum: bool = False,
    group: Optional[int] = None,
) -> Tuple[List[str], Optional[str]]:
    """Return ``(schemes_the_server_will_sign_with, error)`` -- error only when no
    probe drew any response at all.

    ``post_quantum`` probes with an ML-KEM-1024 share instead of X25519, for a server whose
    only group is ML-KEM-1024 (CNSA 2.0): it refuses an X25519 share outright, so with it
    every scheme read as unsupported and the class went unmeasured. ``group`` (one of
    ``tls13.EXTRA_GROUPS``) is offered alone, for a server measured to take none of the default
    groups (R7-03). The key shares are made once for every probe of the enumeration: they are
    the tool's own, and nothing they protect is kept (R7-04)."""
    supported: List[str] = []
    reached = False
    error: Optional[str] = None
    group = _MLKEM1024 if post_quantum else group
    keys, _groups = _keys_for(group)
    for code, name in TLS13_SIGNATURE_SCHEMES.items():
        result = _probe(host, port, sni, code, timeout, connect=connect, keys=keys, group=group)
        server_hello = result.server_hello
        if server_hello is None:
            if result.alert is not None:
                reached = True  # a handshake_failure is still a response
            elif error is None:
                error = result.error
            continue
        reached = True
        if server_hello.is_hello_retry_request:
            continue  # asked to retry rather than accept outright
        if server_hello.negotiated_version != _TLS13_VERSION_CODE:
            continue  # negotiated something other than 1.3: not a 1.3 capability
        if not signs_with(host, port, code, sni, timeout, connect=connect, group=group,
                          keys=keys):
            continue  # answered, but did not sign with this scheme
        supported.append(name)

    if not reached:
        return [], error
    if not supported:
        # A TLS 1.3 server always signs its CertificateVerify (RFC 8446 4.4.3): none confirmed
        # means none could be asked -- a group or a flight this client does not complete --,
        # never "signs with nothing". Said, and the caller leaves the class not measured.
        return [], "no signature scheme could be confirmed in TLS 1.3"
    return supported, None
