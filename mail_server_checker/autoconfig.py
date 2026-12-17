"""Mozilla autoconfig (Thunderbird): a domain handing mail clients their whole account
setup before the user has typed a password.

A client that only knows an e-mail address fetches a small XML document -- the mail
servers, their ports, the socket type, the authentication method -- and provisions the
account from it. Mozilla clients look for it at
``https://autoconfig.<domain>/mail/config-v1.1.xml`` (and at
``https://<domain>/.well-known/autoconfig/...``), but Thunderbird also tries the
``autoconfig.`` host over plain ``http://``. Served over that unauthenticated channel,
an on-path attacker can substitute a document that points the client at
attacker-controlled servers or downgrades it to cleartext authentication and harvest
the credentials -- so this reports a config reachable over plain HTTP.

It never sends credentials: a plain GET of the well-known path, and only when the
``autoconfig.`` host actually resolves, so a domain that runs no autoconfig is silent.
"""

from __future__ import annotations

import re
from typing import List, Optional, Tuple

from . import dns
from .mtasts import (  # shared HTTP/1.1 framing helpers
    MAX_HTTP_RESPONSE,
    _http_complete,
    _parse_response,
)
from .starttls import DEFAULT_TIMEOUT
from .tls import tls12, tls13
from .webclient import http_request, undetermined

_AUTOCONFIG_HOST = "autoconfig"
_AUTOCONFIG_PATH = "/mail/config-v1.1.xml"
#: The domain-hosted location Mozilla clients try after the autoconfig. subdomain.
_WELL_KNOWN_PATH = "/.well-known/autoconfig/mail/config-v1.1.xml"
_HTTPS_PORT = 443
#: A ``<socketType>`` element of a Mozilla autoconfig; the value is plain/SSL/STARTTLS.
_SOCKET_TYPE_RE = re.compile(r"<socketType>\s*([A-Za-z]+)\s*</socketType>", re.IGNORECASE)


def cleartext_provisioning(domain: str, timeout: float = DEFAULT_TIMEOUT) -> Optional[bool]:
    """Whether ``autoconfig.<domain>`` serves a Mozilla autoconfig over plain HTTP.

    True only when the host resolves *and* a plain-HTTP GET returns a recognisable
    autoconfig document (a ``<clientConfig`` root). A host that does not exist, a refused
    connection or a body that is not autoconfig (a 404 page, an HTTPS redirect stub) are
    established absence: False. ``None`` when it could not be told (R4-04): the A lookup got no
    answer, or the server accepted and said nothing usable (a timeout, a cut).
    """
    host = f"{_AUTOCONFIG_HOST}.{domain}"
    addresses, error = dns.query_a(host, timeout)
    if error is not None:
        return None
    if not addresses:
        return False
    body, fetch_error = http_request(f"http://{host}{_AUTOCONFIG_PATH}", "GET", timeout)
    if fetch_error is not None or body is None:
        return None if undetermined(fetch_error) else False
    return b"<clientConfig" in body


def _fetch_config_https(host: str, path: str, timeout: float) -> Tuple[Optional[str], bool]:
    """The body of an autoconfig document fetched over HTTPS (TLS 1.3, then 1.2), or None, and
    whether that None is undetermined: no answer was seen (a timeout, a cut) rather than a
    refusal, an alert or a non-200 status, which say nothing is served there (R4-04).
    """
    request = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        "User-Agent: mail-server-checker\r\n"
        "Accept: */*\r\n"
        "Connection: close\r\n\r\n"
    ).encode("latin1")
    unknown = False
    for exchange in (tls13.exchange_over_tls13, tls12.exchange_over_tls12):
        _alpn, response, error = exchange(
            host, _HTTPS_PORT, request, host, timeout, ["http/1.1"], _http_complete
        )
        if error is not None or not response:
            unknown = unknown or undetermined(error)
            continue
        if len(response) > MAX_HTTP_RESPONSE:
            return None, False  # not a client configuration: nobody serves one this large
        status, body, _media_type = _parse_response(response)
        return (body if status == 200 else None), False
    return None, unknown


def advertised_socket_types(
    domain: str, timeout: float = DEFAULT_TIMEOUT, unanswered: Optional[List[str]] = None,
) -> Optional[List[str]]:
    """The lowercased ``<socketType>`` values the domain's autoconfig advertises over HTTPS.

    Mozilla clients look in two places -- ``autoconfig.<domain>/mail/config-v1.1.xml`` first,
    then ``<domain>/.well-known/autoconfig/mail/config-v1.1.xml`` -- so both are tried in that
    order and the first that serves a config is read. Empty when neither serves one; ``None``
    when neither does but one of them could not be asked (no answer seen, R4-04). A value
    of ``plain`` means the config provisions clients with no encryption at all -- credentials
    and mail in the clear on every connection -- even when the document itself came over HTTPS.
    ``unanswered``, when given, gets each place that could not be asked (``host/path``), so a
    report names only those, not one that answered (R5-06 of mail-BC).
    """
    unknown = False
    for host, path in (
        (f"{_AUTOCONFIG_HOST}.{domain}", _AUTOCONFIG_PATH),
        (domain, _WELL_KNOWN_PATH),
    ):
        body, open_question = _fetch_config_https(host, path, timeout)
        if body is not None:
            return [match.group(1).lower() for match in _SOCKET_TYPE_RE.finditer(body)]
        unknown = unknown or open_question
        if open_question and unanswered is not None:
            unanswered.append(f"{host}{path}")
    return None if unknown else []
