"""What a mail service announces once TLS is up: its capabilities and SASL mechanisms.

The plaintext dialogue before STARTTLS is not the whole story. A server that keeps its
login for TLS (Postfix ``smtpd_tls_auth_only``, Dovecot's default) announces its SASL
mechanisms only inside TLS, and a TLS-from-the-first-byte port (465, 993, 995) has no
plaintext phase at all. Reading only the cleartext side made a deprecated mechanism
(CRAM-MD5) disappear from the report exactly when the operator had hidden it behind TLS, and
never saw one on an implicit-TLS port.

So, once per service, this opens TLS (directly, or through the STARTTLS upgrade) with the
tool's own client and sends the protocol's capability command: ``EHLO`` (SMTP),
``CAPABILITY`` (IMAP), ``CAPA`` (POP3). On an implicit-TLS port the command goes out right
after the handshake, before the greeting is read: IMAP and POP3 servers queue it, and an SMTP
server that enforces greeting synchronisation (Exim) refuses it -- which reads as "not
read", never as "no mechanisms". A handshake the tool's client cannot complete (a server
with no ECDHE-AES-GCM suite) is not a gap of the network either: nothing is recorded, and
only a connection that keeps failing counts against the scan (the budget does that).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Tuple

from .smtp import DEFAULT_EHLO_NAME
from .tls.probe import CLIENT_CERTIFICATE_REQUIRED, DEFAULT_TIMEOUT, RESPONSE_TOO_LONG, Connect
from .tls.tls12 import exchange_over_tls12
from .tls.tls13 import exchange_over_tls13


@dataclass
class InsideTls:
    """What the service said inside TLS."""

    greeting: str = ""
    capabilities: Tuple[str, ...] = ()
    auth_mechanisms: Tuple[str, ...] = ()


#: The command that asks for the capabilities, per protocol.
_REQUESTS: Dict[str, bytes] = {
    "smtp": b"EHLO " + DEFAULT_EHLO_NAME.encode("ascii") + b"\r\n",
    "imap": b"C001 CAPABILITY\r\n",
    "pop3": b"CAPA\r\n",
}

_SMTP_LAST_EHLO_LINE = re.compile(rb"(?m)^250 [^\r\n]*\r\n")
_SMTP_REFUSED = re.compile(rb"(?m)^[45]\d\d [^\r\n]*\r\n")


def _smtp_complete(response: bytes) -> bool:
    return bool(_SMTP_LAST_EHLO_LINE.search(response) or _SMTP_REFUSED.search(response))


def _imap_complete(response: bytes) -> bool:
    return bool(re.search(rb"(?m)^C001 [^\r\n]*\r\n", response))


def _pop3_complete(response: bytes) -> bool:
    return response.endswith(b"\r\n.\r\n") or bool(re.search(rb"(?m)^-ERR[^\r\n]*\r\n", response))


_COMPLETE: Dict[str, Callable[[bytes], bool]] = {
    "smtp": _smtp_complete, "imap": _imap_complete, "pop3": _pop3_complete,
}


def _lines(response: bytes) -> List[str]:
    return [line for line in response.decode("latin1").split("\r\n") if line]


def _parse_smtp(response: bytes) -> Optional[InsideTls]:
    lines = _lines(response)
    greeting = next((line[4:] for line in lines if line.startswith("220")), "")
    ehlo = [line[4:] for line in lines if line.startswith("250")]
    if not ehlo:
        return None  # refused (a synchronisation error, a 421): not measured
    capabilities: List[str] = []
    mechanisms: List[str] = []
    for line in ehlo[1:]:  # the first 250 line is the server's name, not a keyword
        words = line.split()
        if not words:
            continue
        keyword = words[0].upper()
        capabilities.append(keyword)
        if keyword == "AUTH" or keyword.startswith("AUTH="):
            # "AUTH PLAIN LOGIN" or the pre-RFC 4954 "AUTH=PLAIN LOGIN"
            first = keyword[5:] if keyword.startswith("AUTH=") else ""
            mechanisms.extend(word for word in [first, *(w.upper() for w in words[1:])] if word)
    return InsideTls(greeting=greeting, capabilities=tuple(capabilities),
                     auth_mechanisms=tuple(dict.fromkeys(mechanisms)))


def _parse_imap(response: bytes) -> Optional[InsideTls]:
    lines = _lines(response)
    greeting = next((line[2:] for line in lines if line.startswith(("* OK", "* PREAUTH"))), "")
    listed = next((line for line in lines if line.upper().startswith("* CAPABILITY")), None)
    if listed is None:
        return None
    capabilities = tuple(word.upper() for word in listed.split()[2:])
    mechanisms = tuple(word[5:] for word in capabilities if word.startswith("AUTH="))
    return InsideTls(greeting=greeting, capabilities=capabilities, auth_mechanisms=mechanisms)


def _parse_pop3(response: bytes) -> Optional[InsideTls]:
    lines = _lines(response)
    if not response.endswith(b"\r\n.\r\n"):
        return None
    greeting = next((line[3:].strip() for line in lines if line.startswith("+OK")), "")
    body = [line for line in lines if not line.startswith(("+OK", "-ERR")) and line != "."]
    capabilities = tuple(line.split()[0].upper() for line in body)
    mechanisms: Tuple[str, ...] = ()
    for line in body:
        words = line.split()
        if words[0].upper() == "SASL":
            mechanisms = tuple(word.upper() for word in words[1:])
    return InsideTls(greeting=greeting, capabilities=capabilities, auth_mechanisms=mechanisms)


_PARSERS: Dict[str, Callable[[bytes], Optional[InsideTls]]] = {
    "smtp": _parse_smtp, "imap": _parse_imap, "pop3": _parse_pop3,
}


def read_inside_tls(
    host: str, port: int, protocol: str, sni: str = "", timeout: float = DEFAULT_TIMEOUT,
    connect: Optional[Connect] = None,
) -> Tuple[Optional[InsideTls], Optional[str]]:
    """The capabilities the service announces inside TLS, and why they could not be read:
    ``(inside, None)`` once read, ``(None, None)`` for a protocol this does not ask
    (ManageSieve re-sends its capabilities by itself and is read elsewhere), else
    ``(None, reason)`` -- ``handshake`` (no common TLS with the tool's client), ``refused``
    (the command refused or not answered as the protocol says) or ``network`` (the connection
    was lost; the budget records it). A report says which, never nothing."""
    request = _REQUESTS.get(protocol)
    if request is None:
        return None, None
    reason = "handshake"
    for exchange in (exchange_over_tls13, exchange_over_tls12):
        _alpn, response, error = exchange(host, port, request, sni, timeout, [],
                                          _COMPLETE[protocol], connect=connect)
        if error is None:
            inside = _PARSERS[protocol](response)
            return inside, (None if inside is not None else "refused")
        if error.startswith(("connection failed", "network error")):
            reason = "network"
            break  # the connection itself (recorded by the budget), not the TLS
        if error == RESPONSE_TOO_LONG:
            reason = "too-long"  # the server's answer, cut at the size cap (R6-06)
            break
        if error == CLIENT_CERTIFICATE_REQUIRED:
            reason = "client-certificate"  # the empty certificate refused (R10-04)
            break
    return None, reason
