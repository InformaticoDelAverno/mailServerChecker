"""Microsoft Autodiscover: Outlook's equivalent of autoconfig, and its HTTP-redirect leg.

Outlook discovers a domain's mail settings by POSTing to
``https://autodiscover.<domain>/autodiscover/autodiscover.xml``; when that is absent it
falls back to ``http://autodiscover.<domain>/autodiscover/autodiscover.xml`` and follows
whatever HTTP redirect it receives. That plain-HTTP redirect is a Microsoft-blessed but
*forgeable* step: an on-path attacker can answer it with a redirect to a server of their
own and collect the credentials Outlook then sends. This reports the HTTP leg being live,
so it can be preferred away in favour of the HTTPS endpoint or the SRV method. It is only
informational, because the redirect method is a standard, widely deployed mechanism.

It never sends credentials and never POSTs: a plain GET that reads only the status line,
and only when the ``autodiscover.`` host resolves.
"""

from __future__ import annotations

import socket
from typing import Optional

from . import dns
from .starttls import DEFAULT_TIMEOUT

_AUTODISCOVER_HOST = "autodiscover"
_AUTODISCOVER_PATH = "/autodiscover/autodiscover.xml"
_HTTP_PORT = 80


def _http_status(host: str, path: str, timeout: float) -> Optional[int]:
    """The status code of a plain-HTTP GET of ``path`` on ``host``, or None on any failure."""
    request = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        "User-Agent: mail-server-checker\r\n"
        "Accept: */*\r\n"
        "Connection: close\r\n\r\n"
    ).encode("latin1")
    try:
        sock = socket.create_connection((host, _HTTP_PORT), timeout)
    except OSError:
        return None
    try:
        sock.settimeout(timeout)
        sock.sendall(request)
        raw = b""
        while b"\r\n" not in raw:
            chunk = sock.recv(256)
            if not chunk:
                break
            raw += chunk
    except OSError:
        return None
    finally:
        sock.close()
    fields = raw.split(b"\r\n", 1)[0].split(b" ")
    if len(fields) >= 2 and fields[1].isdigit():
        return int(fields[1])
    return None


def http_redirect_method(domain: str, timeout: float = DEFAULT_TIMEOUT) -> bool:
    """Whether ``autodiscover.<domain>`` answers the plain-HTTP leg with a redirect.

    True only when the host resolves *and* a plain-HTTP GET of the Autodiscover path returns
    a 3xx redirect -- Outlook's forgeable HTTP-redirect method. A host that does not resolve,
    a failed request, or any non-redirect status all read as no exposure.
    """
    host = f"{_AUTODISCOVER_HOST}.{domain}"
    addresses, error = dns.query_a(host, timeout)
    if error is not None or not addresses:
        return False
    status = _http_status(host, _AUTODISCOVER_PATH, timeout)
    return status is not None and 300 <= status < 400
