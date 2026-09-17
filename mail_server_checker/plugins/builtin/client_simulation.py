"""Which well-known mail clients could complete a handshake with this service.

SSL Labs and testssl.sh answer this by re-negotiating with each client's real
ClientHello. A read-only plugin cannot open a socket, but it does not need to: the
scan already enumerated every protocol version and cipher suite the service accepts,
so the answer is a *computation* over what was observed -- a client connects when it
shares a protocol version and a cipher family with the service. That is exactly what
a plugin is for.

The "clients" here are the software that speaks to a mail service: sending MTAs
(Postfix, Exim, Microsoft) for an MX on port 25, and mail user agents (Thunderbird,
Outlook, mobile) for submission/IMAP/POP3. This is an approximate capability model
(each client is a curated profile of the protocol versions and cipher families it
supports), reported as an observation -- it never changes the grade. For an MX,
"cannot connect" usually means opportunistic delivery falls back to cleartext rather
than failing; for a submission/mailbox client it means the user cannot connect at all.
"""

from __future__ import annotations

from typing import Any, List, Optional

from mail_server_checker.plugins import Detected, ServerView

ID = "CLIENT-SIMULATION"
NAME = "Mail-client compatibility (simulated)"
SEVERITY = "info"
DESCRIPTION = (
    "Well-known mail clients (sending MTAs and mail user agents) that could not complete a "
    "handshake with this service, from an approximate model of each client's protocol and "
    "cipher-family support. Turning away an obsolete client is often intended; this only makes "
    "the trade-off visible."
)
REMEDIATION = (
    "If a client that must be supported cannot connect, offer a protocol version and cipher "
    "family it accepts; if it is obsolete, no action is needed."
)
KIND = "check"


def _family(cipher: str) -> str:
    """A cipher suite's family: the key exchange, authentication and AEAD/CBC/stream shape that
    decides whether a client can use it. Names come from the tool's own tables."""
    if cipher.startswith(("TLS_AES_", "TLS_CHACHA20_")):
        return "tls13"
    if "RC4" in cipher:
        return "rc4"
    if "3DES" in cipher:
        return "3des"
    aead = "_GCM_" in cipher or "CHACHA20" in cipher
    if "ECDHE_ECDSA" in cipher:
        exchange = "ecdhe_ecdsa"
    elif "ECDHE_RSA" in cipher:
        exchange = "ecdhe_rsa"
    elif "DHE_RSA" in cipher:
        exchange = "dhe_rsa"  # ephemeral, forward-secret -- not static-RSA key transport
    else:
        exchange = "rsa"
    return f"{exchange}_{'aead' if aead else 'cbc'}"


# Modern clients negotiate forward-secret AEAD, whether the group is ECDHE or plain DHE; a
# DHE_RSA_AES_GCM-only server is reachable by Postfix 3.6+/Thunderbird/M365, not turned away.
_MODERN_AEAD = ("tls13", "ecdhe_ecdsa_aead", "ecdhe_rsa_aead", "dhe_rsa_aead")


class _Client:
    __slots__ = ("families", "name", "protocols")

    def __init__(self, name: str, protocols: tuple, families: tuple) -> None:
        self.name = name
        self.protocols = frozenset(protocols)
        self.families = frozenset(families)


# Curated mail clients: the protocol versions and cipher families each supports. Kept to
# widely-deployed, unambiguous profiles; a client connects iff it shares a protocol AND a
# cipher family with the service. Approximate on purpose (see the module docstring).
_CLIENTS = [
    _Client("Modern MTA / MUA (OpenSSL 1.1.1+/3, Postfix 3.6+, Thunderbird)",
            ("tls1_2", "tls1_3"), _MODERN_AEAD),
    _Client("Microsoft 365 / Exchange Online", ("tls1_2", "tls1_3"), _MODERN_AEAD),
    _Client("MTA on OpenSSL 1.0.2 (Postfix 2.x / older Exim)", ("tls1_0", "tls1_1", "tls1_2"),
            ("ecdhe_ecdsa_aead", "ecdhe_rsa_aead", "ecdhe_ecdsa_cbc", "ecdhe_rsa_cbc",
             "dhe_rsa_aead", "dhe_rsa_cbc", "rsa_aead", "rsa_cbc", "3des")),
    _Client("Legacy desktop MUA (old Outlook)", ("tls1_0", "tls1_1", "tls1_2"),
            ("ecdhe_rsa_aead", "ecdhe_rsa_cbc", "dhe_rsa_aead", "dhe_rsa_cbc",
             "rsa_aead", "rsa_cbc", "3des")),
    _Client("Ancient MTA / MUA (TLS 1.0, RSA/3DES)", ("tls1_0",), ("rsa_cbc", "3des", "rc4")),
]


def check(service: ServerView) -> Optional[Any]:
    if not service.supported_protocols:
        return None  # nothing was negotiated (a cleartext or unreachable service)
    service_protocols = set(service.supported_protocols)
    service_families = {_family(cipher) for cipher in service.offered_ciphers}
    turned_away: List[str] = []
    for client in _CLIENTS:
        if not (client.protocols & service_protocols):
            turned_away.append(f"{client.name}: no shared protocol version")
        elif not (client.families & service_families):
            turned_away.append(f"{client.name}: no shared cipher (needs another key type/suite)")
    if not turned_away:
        return None
    return Detected(evidence=turned_away)
