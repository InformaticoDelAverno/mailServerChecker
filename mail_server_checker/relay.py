"""Active SMTP-policy probes: open relay, and VRFY/EXPN user enumeration.

**Open relay:** would the server relay mail between two outsiders? An open relay
accepts a message from any sender to any recipient, both outside its own domains --
the misconfiguration that turns a mail server into a spam cannon. The probe drives the
plaintext SMTP envelope only: ``EHLO``, ``MAIL FROM`` an external address, ``RCPT TO``
a *different* external address, and reads the reply. It **never sends DATA**, so no
message is ever created or relayed, and both addresses use RFC 2606 reserved domains
that cannot be delivered to.

**User enumeration:** does the server confirm addresses via ``VRFY`` or expand a list
via ``EXPN`` (RFC 5321 3.5)? A server that answers with a ``250``/``251`` lets an
attacker harvest valid recipients for spear-phishing; a hardened one returns ``252``
or ``502``.

Both speak SMTP commands to the server, so they are active checks that run only behind
``--active`` and only against SMTP services.
"""

from __future__ import annotations

import contextlib
from dataclasses import dataclass

from . import budget
from .smtp import CRLF, DEFAULT_EHLO_NAME, _read_reply
from .starttls import DEFAULT_TIMEOUT, StartTlsError

#: A sender and a recipient in two different RFC 2606 reserved domains -- both outside
#: any real domain, so accepting them is relaying for outsiders, and neither can receive.
_FROM = "relay-test@example.com"
_TO = "relay-test@example.net"


@dataclass
class OpenRelayResult:
    """The outcome of the open-relay probe."""

    tested: bool = False
    is_open: bool = False
    detail: str = ""


def check_open_relay(
    host: str, port: int, ehlo_name: str = DEFAULT_EHLO_NAME, timeout: float = DEFAULT_TIMEOUT
) -> OpenRelayResult:
    """Whether the SMTP server at ``host:port`` accepts an external-to-external relay."""
    try:
        sock = budget.connect((host, port), timeout)
    except (OSError, ValueError):
        return OpenRelayResult(detail="connection failed")
    sock.settimeout(timeout)
    buffer = bytearray()
    try:
        if _read_reply(sock, buffer).code != 220:
            return OpenRelayResult(detail="no SMTP greeting")
        sock.sendall(b"EHLO " + ehlo_name.encode("ascii") + CRLF)
        _read_reply(sock, buffer)  # the capabilities do not matter for the relay test
        sock.sendall(b"MAIL FROM:<" + _FROM.encode("ascii") + b">" + CRLF)
        mail = _read_reply(sock, buffer)
        if mail.code >= 400:
            return OpenRelayResult(tested=True, detail=f"MAIL FROM refused ({mail.code})")
        sock.sendall(b"RCPT TO:<" + _TO.encode("ascii") + b">" + CRLF)
        rcpt = _read_reply(sock, buffer)
        # Abort the transaction without DATA: no message is ever created or relayed.
        with contextlib.suppress(OSError):
            sock.sendall(b"QUIT" + CRLF)
        if 200 <= rcpt.code < 300:
            return OpenRelayResult(
                tested=True, is_open=True,
                detail=f"accepted external->external relay (RCPT {rcpt.code})",
            )
        return OpenRelayResult(tested=True, detail=f"relay refused (RCPT {rcpt.code})")
    except (StartTlsError, OSError) as exc:
        return OpenRelayResult(detail=f"error during the probe: {exc}")
    finally:
        sock.close()


#: An RFC 5321 4.5.1 required alias: a VRFY/EXPN that confirms it is functional (and leaks).
_ENUM_USER = "postmaster"


@dataclass
class UserEnumerationResult:
    """The outcome of the VRFY/EXPN user-enumeration probe."""

    tested: bool = False
    vrfy_open: bool = False
    expn_open: bool = False
    detail: str = ""


def check_user_enumeration(
    host: str, port: int, ehlo_name: str = DEFAULT_EHLO_NAME, timeout: float = DEFAULT_TIMEOUT
) -> UserEnumerationResult:
    """Whether the SMTP server confirms an address via ``VRFY`` or ``EXPN`` (RFC 5321 3.5).

    A ``250``/``251`` reply means the command is functional and leaks valid recipients; a
    ``252``/``502``/``550`` means it is disabled or refuses to verify. It never sends a
    message. Both are read on the plaintext connection, before any STARTTLS upgrade.
    """
    try:
        sock = budget.connect((host, port), timeout)
    except (OSError, ValueError):
        return UserEnumerationResult(detail="connection failed")
    sock.settimeout(timeout)
    buffer = bytearray()
    try:
        if _read_reply(sock, buffer).code != 220:
            return UserEnumerationResult(detail="no SMTP greeting")
        sock.sendall(b"EHLO " + ehlo_name.encode("ascii") + CRLF)
        _read_reply(sock, buffer)
        sock.sendall(b"VRFY " + _ENUM_USER.encode("ascii") + CRLF)
        vrfy = _read_reply(sock, buffer)
        sock.sendall(b"EXPN " + _ENUM_USER.encode("ascii") + CRLF)
        expn = _read_reply(sock, buffer)
        with contextlib.suppress(OSError):
            sock.sendall(b"QUIT" + CRLF)
        return UserEnumerationResult(
            tested=True,
            vrfy_open=vrfy.code in (250, 251),
            expn_open=expn.code in (250, 251),
            detail=f"VRFY {vrfy.code}, EXPN {expn.code}",
        )
    except (StartTlsError, OSError) as exc:
        return UserEnumerationResult(detail=f"error during the probe: {exc}")
    finally:
        sock.close()
