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

import re
from dataclasses import replace
from typing import Optional, Sequence, Tuple

from . import dns, webclient
from .models import MtaStsPolicy
from .starttls import DEFAULT_TIMEOUT
from .tls import tls12, tls13
from .tls.probe import RESPONSE_TOO_LONG

_HTTPS_PORT = 443
_POLICY_PATH = "/.well-known/mta-sts.txt"
_MAX_MAX_AGE = 31557600  # RFC 8461 3.2: max_age upper bound (one year)
#: The most an HTTPS answer may hold (headers and body). RFC 8461 3.3: a sender SHOULD cap the
#: policy at 64 KiB; without a cap a server streaming a body without end filled the memory.
MAX_HTTP_RESPONSE = 64 * 1024


#: RFC 8461 3.1: the TXT record's ``id`` is 1 to 32 letters and digits, and REQUIRED.
_ID = re.compile(r"[A-Za-z0-9]{1,32}")


def _txt_id(record: str) -> str:
    """The ``id=`` value of the ``_mta-sts`` TXT record."""
    for part in record.split(";"):
        stripped = part.strip()
        if stripped.lower().startswith("id="):
            return stripped[3:].strip()
    return ""


def _http_complete(data: bytes) -> bool:
    """Whether a whole HTTP/1.1 response is in ``data`` (headers + full body).

    Returns True once ``Content-Length`` bytes of body are in hand, or once more than
    :data:`MAX_HTTP_RESPONSE` bytes are; otherwise False, so the exchange reads on until the
    ``Connection: close`` server closes.
    """
    if len(data) > MAX_HTTP_RESPONSE:
        return True  # enough: the caller refuses an answer this large
    if b"\r\n\r\n" not in data:
        return False
    head, _, body = data.partition(b"\r\n\r\n")
    for line in head.split(b"\r\n")[1:]:
        if line.lower().startswith(b"content-length:"):
            value = line.split(b":", 1)[1].strip()
            # bytes.isdigit() is ASCII-only, and int() alone would take "1_0" or "+5"
            return value.isdigit() and len(body) >= int(value)
    return False


def _parse_response(raw: bytes) -> Tuple[int, str, str]:
    """The status code, decoded body and media type (lower-cased, without parameters; empty
    when there is no Content-Type) of an HTTP/1.1 response."""
    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    fields = lines[0].split(b" ", 2)
    status = int(fields[1]) if len(fields) >= 2 and fields[1].isdigit() else 0
    media_type = ""
    for line in lines[1:]:
        name, _, value = line.partition(b":")
        if name.strip().lower() == b"content-type":
            media_type = value.split(b";", 1)[0].strip().lower().decode("latin1")
    return status, body.decode("latin1", errors="replace"), media_type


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
    open_question: Optional[str] = None
    for exchange in (tls13.exchange_over_tls13, tls12.exchange_over_tls12):
        _alpn, response, error = exchange(
            host, _HTTPS_PORT, request, host, timeout, ["http/1.1"], _http_complete
        )
        if error == RESPONSE_TOO_LONG:
            return "", "policy response larger than 64 KiB (RFC 8461 3.3)"
        if error is not None or not response:
            last_error = error if error is not None else _EMPTY_RESPONSE
            # A version that got no answer leaves the question open even if the other said no:
            # the policy might be served over it (R5-02 of mail-BC).
            open_question = open_question or (
                last_error if fetch_undetermined(last_error) else None)
            continue
        if len(response) > MAX_HTTP_RESPONSE:
            return "", "policy response larger than 64 KiB (RFC 8461 3.3)"
        status, body, media_type = _parse_response(response)
        if status != 200:
            return "", f"policy fetch returned HTTP {status}"
        if media_type != "text/plain":
            # RFC 8461 3.2: "senders SHOULD validate that the media type is 'text/plain' to
            # guard against cases where web servers allow untrusted users to host non-text
            # content": a sender that does discards the policy, so it protects nothing.
            return "", (f"policy served as {media_type or 'no Content-Type'}, not text/plain "
                        "(RFC 8461 3.2)")
        return body, None
    return "", open_question or last_error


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
        elif key == "max_age" and value.isascii() and value.isdigit():  # see dmarc.parse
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


def mx_matches(host: str, patterns: Sequence[str]) -> bool:
    """Whether an MX host matches an MTA-STS mx pattern: exact, or one leading ``*.`` label
    (RFC 8461 4.1 -- the wildcard stands for exactly one DNS label)."""
    name = host.rstrip(".").lower()
    for pattern in patterns:
        candidate = pattern.rstrip(".").lower()
        if candidate.startswith("*."):
            suffix = candidate[1:]  # keeps the leading dot, e.g. ".example.com"
            if name.endswith(suffix):
                label = name[: -len(suffix)]
                if label and "." not in label:
                    return True
        elif name == candidate:
            return True
    return False


#: The error of a policy fetch whose server accepted the TLS connection and sent nothing.
_EMPTY_RESPONSE = "empty policy response"


def fetch_undetermined(error: Optional[str]) -> bool:
    """Whether a policy fetch that failed with ``error`` got no answer at all -- a timeout, a
    cut, a server that accepted and said nothing -- so whether a policy is served is not known.
    A refused connection, a TLS alert or an HTTP status is the server's answer."""
    return webclient.undetermined(error) or (error or "").startswith(_EMPTY_RESPONSE)


def undetermined(policy: MtaStsPolicy, host: str) -> bool:
    """Whether it could not be established if the domain's MTA-STS policy protects ``host``
    (RFC 8461): the ``_mta-sts`` lookup got no answer; a policy is published but its fetch got
    no answer (it may be in ``enforce``); or one that would protect ``host`` was fetched but
    its HTTPS certificate was not checked (no trust store, ``--no-trust``, the retrieval got no
    answer) -- a sender discards a policy it cannot authenticate (3.3). Neither "protects" nor
    "does not": the STARTTLS-stripping check and the conformance profiles say "not known"."""
    if not policy.present:
        return policy.error is not None
    if not policy.policy_fetched:
        return not policy.multiple_records and fetch_undetermined(policy.error)
    return policy.authenticated is None and protects(replace(policy, authenticated=True), host)


def protects(policy: Optional[MtaStsPolicy], host: str) -> bool:
    """Whether an MTA-STS policy makes a sender REQUIRE authenticated TLS to ``host``.

    Only a single, valid ``v=STSv1`` record with an ``id`` (RFC 8461 3.1), a fetched policy in
    ``enforce`` mode whose HTTPS certificate validated (3.3: a sender discards one it cannot
    authenticate) and whose ``mx`` list names this exchanger (4.1: a sender delivers only to
    the listed ones, and an unlisted one is exactly the hole). One place answers it, because
    the STARTTLS-stripping check and the conformance profiles both ask.
    """
    return (
        policy is not None and policy.present and not policy.multiple_records
        and policy.valid and policy.mode == "enforce" and policy.authenticated is True
        and mx_matches(host, policy.mx)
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
    # RFC 8461 3.1: a TXT record without a valid id is syntactically invalid, and a sender then
    # "MUST assume the recipient domain does not have an available MTA-STS Policy" -- however
    # good the HTTPS policy is. So the policy is read (for the report) but never counts as valid.
    if not _ID.fullmatch(policy.id):
        policy.valid = False
    return policy
