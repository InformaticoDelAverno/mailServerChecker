"""A tiny plaintext HTTP/1.1 client for the revocation checks (OCSP and CRL).

OCSP responders and CRL distribution points are nearly always plain ``http://``,
so this GETs or POSTs to one and returns the response body. Deliberately minimal:
no redirects, no TLS, no chunked decoding -- just enough to fetch a DER blob from a
URL the certificate itself named.
"""

from __future__ import annotations

import ipaddress
from typing import Optional, Tuple
from urllib.parse import quote

from . import budget
from .names import hostname_problem

#: The most a response may hold. The largest CRLs of public CAs run to a few MiB; a server that
#: streams without end (the URL is the certificate's, so the server's choice) is cut here.
MAX_RESPONSE = 16 * 1024 * 1024

#: What a path keeps as written when it is encoded: RFC 3986 pchar and the query separators,
#: and ``%`` (an escape the certificate already wrote). The rest is percent-encoded.
_PATH_SAFE = "/?=&%:;,+@!$'()*~-._"


def parse_url(url: str) -> Tuple[Optional[Tuple[str, int, str]], Optional[str]]:
    """``((host, port, request_target), None)`` for a plain ``http://`` URL the tool may
    fetch, or ``(None, why)``.

    The URL comes from a certificate the scanned server chose (AIA, OCSP, CRL) or from a
    name in DNS, and it is written into the request line and the ``Host`` header: a CR or LF
    in it would let that server make the tool send requests of its own -- another method,
    headers, a body, another protocol -- to any host and port. So only visible ASCII is taken
    (no control character, space, DEL or non-ASCII byte anywhere: RFC 3986 2), the authority
    must be a host name or an IP literal with an optional port (no ``user@``), and the path is
    percent-encoded before it is sent."""
    if url[:7].lower() != "http://":
        return None, "the URL is not plain HTTP"
    if any(not 0x21 <= ord(char) <= 0x7E for char in url):
        return None, "the URL has a control character, a space or a non-ASCII byte"
    rest = url[len("http://"):].split("#", 1)[0]
    cut = min((index for index in (rest.find("/"), rest.find("?")) if index >= 0),
              default=len(rest))
    authority, path = rest[:cut], rest[cut:]
    if "@" in authority:
        return None, "the URL has a bad host"
    if authority.startswith("["):
        literal, bracket, port_text = authority[1:].partition("]")
        if not bracket or (port_text and not port_text.startswith(":")):
            return None, "the URL has a bad host"
        host, port_text = literal, port_text[1:]
        try:
            if ipaddress.ip_address(host).version != 6:
                return None, "the URL has a bad host"
        except ValueError:
            return None, "the URL has a bad host"
    else:
        host, _, port_text = authority.partition(":")
        if hostname_problem(host) is not None:
            return None, "the URL has a bad host"
    # int() alone takes non-ASCII digits and signs, and a port past 65535 makes
    # create_connection raise OverflowError -- not an OSError -- which ended the scan; only 1
    # to 5 ASCII digits naming a real port are taken.
    if port_text and not (port_text.isascii() and port_text.isdigit() and len(port_text) <= 5
                          and 0 < int(port_text) < 65536):
        return None, "the URL has a bad port"
    port = int(port_text) if port_text else 80
    target = quote(path if path.startswith("/") else "/" + path, safe=_PATH_SAFE)
    return (host, port, target), None


#: The errors of :func:`http_request` that are not an answer of the server: the URL was refused,
#: or the request or its reply did not get through.
_FETCH_FAILURES = ("the URL ", "connection failed", "network error", "response larger",
                   "malformed HTTP response")


def is_fetch_failure(error: Optional[str]) -> bool:
    """Whether ``error`` (from :func:`http_request`) means nothing was fetched -- as opposed
    to a reply that came and was not what was asked for (an unauthentic OCSP answer...)."""
    return error is not None and error.startswith(_FETCH_FAILURES)

#: What an error text says when the answer was never seen -- a lookup without an answer, a
#: timeout, a cut or a reset -- as opposed to the server's own answer (a refused connection, a
#: name that does not exist, a TLS alert, an HTTP status). See :func:`undetermined`.
_UNDETERMINED_MARKERS = ("timed out", "time limit", "reset", "connection closed",
                         "network error", "rcode", "temporary failure", "malformed http",
                         "broken pipe", "cancelled")


def undetermined(error: Optional[str]) -> bool:
    """Whether a failed fetch or exchange (``error``) leaves its question open: nothing was
    learnt about whether the resource exists (a timeout, a cut, a lookup without an answer, a
    server that accepted and said nothing usable). A refused connection or a name that does not
    resolve is an answer: nothing is served there (R4-04)."""
    return error is not None and any(marker in error.lower() for marker in _UNDETERMINED_MARKERS)


def http_request(
    url: str, method: str, timeout: float, body: bytes = b"", content_type: str = "",
) -> Tuple[Optional[bytes], Optional[str]]:
    """Fetch ``url``; return ``(response_body, error)`` with exactly one set. A URL
    :func:`parse_url` refuses is never contacted; whether a failure leaves something not
    measured is the caller's to say (:func:`is_fetch_failure`), as it may have another URL."""
    parsed, problem = parse_url(url)
    if parsed is None:
        return None, problem
    host, port, target = parsed
    host_header = f"[{host}]" if ":" in host else host
    if port != 80:
        host_header += f":{port}"
    lines = [f"{method} {target} HTTP/1.1", f"Host: {host_header}", "Connection: close"]
    if body:
        lines += [f"Content-Type: {content_type}", f"Content-Length: {len(body)}"]
    request = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii") + body

    try:
        sock = budget.connect((host, port), timeout)
    except (OSError, ValueError) as exc:  # ValueError: a name IDNA refuses
        return None, f"connection failed: {exc}"
    try:
        sock.settimeout(timeout)
        sock.sendall(request)
        raw = bytearray()
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            raw += chunk
            if len(raw) > MAX_RESPONSE:
                return None, "response larger than 16 MiB"
    except OSError as exc:
        return None, f"network error: {exc}"
    finally:
        sock.close()

    if b"\r\n\r\n" not in raw:
        return None, "malformed HTTP response"
    return bytes(raw.split(b"\r\n\r\n", 1)[1]), None
