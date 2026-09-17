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
from typing import List, Optional

from . import dns
from .mtasts import _http_complete, _parse_response  # shared HTTP/1.1 framing helpers
from .starttls import DEFAULT_TIMEOUT
from .tls import tls12, tls13
from .webclient import http_request

_AUTOCONFIG_HOST = "autoconfig"
_AUTOCONFIG_PATH = "/mail/config-v1.1.xml"
#: The domain-hosted location Mozilla clients try after the autoconfig. subdomain.
_WELL_KNOWN_PATH = "/.well-known/autoconfig/mail/config-v1.1.xml"
_HTTPS_PORT = 443
#: A ``<socketType>`` element of a Mozilla autoconfig; the value is plain/SSL/STARTTLS.
_SOCKET_TYPE_RE = re.compile(r"<socketType>\s*([A-Za-z]+)\s*</socketType>", re.IGNORECASE)


def cleartext_provisioning(domain: str, timeout: float = DEFAULT_TIMEOUT) -> bool:
    """Whether ``autoconfig.<domain>`` serves a Mozilla autoconfig over plain HTTP.

    True only when the host resolves *and* a plain-HTTP GET returns a recognisable
    autoconfig document (a ``<clientConfig`` root); a host that does not resolve, a
    failed fetch or a body that is not autoconfig (a 404 page, an HTTPS redirect stub)
    all read as no cleartext exposure.
    """
    host = f"{_AUTOCONFIG_HOST}.{domain}"
    addresses, error = dns.query_a(host, timeout)
    if error is not None or not addresses:
        return False
    body, fetch_error = http_request(f"http://{host}{_AUTOCONFIG_PATH}", "GET", timeout)
    if fetch_error is not None or body is None:
        return False
    return b"<clientConfig" in body


def _fetch_config_https(host: str, path: str, timeout: float) -> Optional[str]:
    """The body of an autoconfig document fetched over HTTPS (TLS 1.3, then 1.2), or None.

    None both when no connection or non-200 answer comes back and when nothing is served
    there at all -- the caller treats "no config" and "unreachable" alike.
    """
    request = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        "User-Agent: mail-server-checker\r\n"
        "Accept: */*\r\n"
        "Connection: close\r\n\r\n"
    ).encode("latin1")
    for exchange in (tls13.exchange_over_tls13, tls12.exchange_over_tls12):
        _alpn, response, error = exchange(
            host, _HTTPS_PORT, request, host, timeout, ["http/1.1"], _http_complete
        )
        if error is not None or not response:
            continue
        status, body = _parse_response(response)
        return body if status == 200 else None
    return None


def advertised_socket_types(domain: str, timeout: float = DEFAULT_TIMEOUT) -> List[str]:
    """The lowercased ``<socketType>`` values the domain's autoconfig advertises over HTTPS.

    Mozilla clients look in two places -- ``autoconfig.<domain>/mail/config-v1.1.xml`` first,
    then ``<domain>/.well-known/autoconfig/mail/config-v1.1.xml`` -- so both are tried in that
    order and the first that serves a config is read. Empty when neither is reachable. A value
    of ``plain`` means the config provisions clients with no encryption at all -- credentials
    and mail in the clear on every connection -- even when the document itself came over HTTPS.
    """
    for host, path in (
        (f"{_AUTOCONFIG_HOST}.{domain}", _AUTOCONFIG_PATH),
        (domain, _WELL_KNOWN_PATH),
    ):
        body = _fetch_config_https(host, path, timeout)
        if body is not None:
            return [match.group(1).lower() for match in _SOCKET_TYPE_RE.finditer(body)]
    return []
