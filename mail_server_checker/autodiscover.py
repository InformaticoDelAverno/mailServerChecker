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

from typing import Optional, Tuple

from . import budget, dns
from .starttls import DEFAULT_TIMEOUT
from .webclient import undetermined

_AUTODISCOVER_HOST = "autodiscover"
_AUTODISCOVER_PATH = "/autodiscover/autodiscover.xml"
_HTTP_PORT = 80
#: Only the status line is read: a server that sends one without end is not read past this.
_MAX_STATUS_LINE = 1024


def _http_status(host: str, path: str, timeout: float) -> Tuple[Optional[int], bool]:
    """The status code of a plain-HTTP GET of ``path`` on ``host`` (None when there is none),
    and whether the question stays open: no answer was seen (a timeout, a cut, a server that
    accepted and sent no status line) rather than a refused connection or a name that does not
    resolve, which say nothing is served there (R4-04)."""
    request = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        "User-Agent: mail-server-checker\r\n"
        "Accept: */*\r\n"
        "Connection: close\r\n\r\n"
    ).encode("latin1")
    try:
        sock = budget.connect((host, _HTTP_PORT), timeout)
    except (OSError, ValueError) as exc:
        return None, undetermined(str(exc))
    try:
        sock.settimeout(timeout)
        sock.sendall(request)
        raw = b""
        while b"\r\n" not in raw and len(raw) < _MAX_STATUS_LINE:
            chunk = sock.recv(256)
            if not chunk:
                break
            raw += chunk
    except OSError:
        return None, True  # accepted, then a timeout or a cut: no answer was seen
    finally:
        sock.close()
    fields = raw.split(b"\r\n", 1)[0].split(b" ")
    if len(fields) >= 2 and fields[1].isdigit():
        return int(fields[1]), False
    return None, True  # accepted and said nothing usable: no answer either


def http_redirect_method(domain: str, timeout: float = DEFAULT_TIMEOUT) -> Optional[bool]:
    """Whether ``autodiscover.<domain>`` answers the plain-HTTP leg with a redirect.

    True only when the host resolves *and* a plain-HTTP GET of the Autodiscover path returns
    a 3xx redirect -- Outlook's forgeable HTTP-redirect method. A host that does not exist, a
    refused connection or any non-redirect status are no exposure: False. ``None`` when it could
    not be told (R4-04): the A lookup got no answer, or the server never answered the GET.
    """
    host = f"{_AUTODISCOVER_HOST}.{domain}"
    addresses, error = dns.query_a(host, timeout)
    if error is not None:
        return None
    if not addresses:
        return False
    status, unknown = _http_status(host, _AUTODISCOVER_PATH, timeout)
    if status is None:
        return None if unknown else False
    return 300 <= status < 400
