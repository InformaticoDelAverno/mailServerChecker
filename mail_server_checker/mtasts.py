"""MTA-STS (RFC 8461): a domain's commitment to authenticated TLS for inbound mail.

MTA-STS lives in two places, on purpose: a TXT record at ``_mta-sts.<domain>``
(``v=STSv1; id=...``) that a sender notices has changed, and the policy itself,
fetched over HTTPS from ``https://mta-sts.<domain>/.well-known/mta-sts.txt``. The
HTTPS leg is the point -- it cannot be forged the way a plain DNS record can -- so
the policy states ``mode`` (``enforce``/``testing``/``none``), the ``mx`` host
patterns it authorises and a ``max_age``.

This reads the TXT record and, if present, fetches and parses the policy over a
direct TLS connection to port 443 (implicit TLS -- no STARTTLS here), trying TLS
1.3 first and falling back to 1.2. It reports the *published* policy; validating
the policy endpoint's certificate is a refinement for the scoring phase.
"""

from __future__ import annotations

from typing import Optional, Tuple

from . import dns
from .models import MtaStsPolicy
from .starttls import DEFAULT_TIMEOUT
from .tls import tls12, tls13

_HTTPS_PORT = 443
_POLICY_PATH = "/.well-known/mta-sts.txt"
_MAX_MAX_AGE = 31557600  # RFC 8461 3.2: max_age upper bound (one year)


def _txt_id(record: str) -> str:
    """The ``id=`` value of the ``_mta-sts`` TXT record."""
    for part in record.split(";"):
        stripped = part.strip()
        if stripped.lower().startswith("id="):
            return stripped[3:].strip()
    return ""


def _http_complete(data: bytes) -> bool:
    """Whether a whole HTTP/1.1 response is in ``data`` (headers + full body).

    Returns True once ``Content-Length`` bytes of body are in hand; otherwise
    False, so the exchange reads on until the ``Connection: close`` server closes.
    """
    if b"\r\n\r\n" not in data:
        return False
    head, _, body = data.partition(b"\r\n\r\n")
    for line in head.split(b"\r\n")[1:]:
        if line.lower().startswith(b"content-length:"):
            try:
                return len(body) >= int(line.split(b":", 1)[1].strip())
            except ValueError:
                return False
    return False


def _parse_response(raw: bytes) -> Tuple[int, str]:
    """The status code and decoded body of an HTTP/1.1 response."""
    head, _, body = raw.partition(b"\r\n\r\n")
    fields = head.split(b"\r\n")[0].split(b" ", 2)
    status = int(fields[1]) if len(fields) >= 2 and fields[1].isdigit() else 0
    return status, body.decode("latin1", errors="replace")


def _fetch_policy(domain: str, timeout: float) -> Tuple[str, Optional[str]]:
    """Fetch the MTA-STS policy body over HTTPS, or ``("", error)``."""
    host = f"mta-sts.{domain}"
    request = (
        f"GET {_POLICY_PATH} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        "User-Agent: mail-server-checker\r\n"
        "Accept: */*\r\n"
        "Connection: close\r\n\r\n"
    ).encode("latin1")
    last_error: Optional[str] = "policy fetch failed"
    for exchange in (tls13.exchange_over_tls13, tls12.exchange_over_tls12):
        _alpn, response, error = exchange(
            host, _HTTPS_PORT, request, host, timeout, ["http/1.1"], _http_complete
        )
        if error is not None:
            last_error = error
            continue
        if not response:
            last_error = "empty policy response"
            continue
        status, body = _parse_response(response)
        if status == 200:
            return body, None
        return "", f"policy fetch returned HTTP {status}"
    return "", last_error


def _parse_policy(body: str, policy: MtaStsPolicy) -> None:
    """Fill ``policy`` from the ``key: value`` lines of an MTA-STS policy file, and record whether
    the body is well-formed (RFC 8461 3.2)."""
    version_ok = False
    for line in body.splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip().lower()
        value = value.strip()
        if key == "version":
            version_ok = value.lower() == "stsv1"
        elif key == "mode":
            policy.mode = value.lower()
        elif key == "mx":
            policy.mx = (*policy.mx, value)
        elif key == "max_age" and value.isdigit():
            policy.max_age = int(value)
    # RFC 8461 3.2: version, mode and max_age are REQUIRED, and at least one mx is REQUIRED when the
    # mode applies TLS (enforce/testing). A body missing any of these is malformed; a conforming
    # sender does not apply it (3.2/5), so it must not read as a valid, enforcing policy.
    policy.valid = (
        version_ok
        and policy.mode in ("enforce", "testing", "none")
        and policy.max_age is not None
        and 0 < policy.max_age <= _MAX_MAX_AGE
        and (policy.mode == "none" or bool(policy.mx))
    )


def evaluate(domain: str, timeout: float = DEFAULT_TIMEOUT) -> MtaStsPolicy:
    """Read the domain's MTA-STS TXT record and, if present, fetch its HTTPS policy."""
    records, error = dns.query_txt(f"_mta-sts.{domain}", timeout)
    if error is not None:
        return MtaStsPolicy(error=error)
    sts_records = [record for record in records if record.lower().startswith("v=stsv1")]
    if not sts_records:
        return MtaStsPolicy(present=False)
    if len(sts_records) > 1:
        # RFC 8461 3.1: more than one v=STSv1 TXT record makes senders assume the domain has no
        # MTA-STS policy, so do not fetch or enforce it -- report it as present-but-invalid.
        return MtaStsPolicy(present=True, multiple_records=True)
    policy = MtaStsPolicy(present=True, id=_txt_id(sts_records[0]))
    body, fetch_error = _fetch_policy(domain, timeout)
    if fetch_error is not None:
        policy.error = fetch_error
        return policy
    policy.policy_fetched = True
    _parse_policy(body, policy)
    return policy
