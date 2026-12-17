"""DKIM (RFC 6376): the public keys a domain publishes to sign its mail.

A DKIM key lives in a TXT record at ``<selector>._domainkey.<domain>`` as
``v=DKIM1; k=rsa; p=<base64 key>``. The selector is chosen by the signer and
named in each message's DKIM-Signature header, so it cannot be discovered from
DNS alone; this probes a list of common selectors (Google, Microsoft 365, Amazon
SES, ProtonMail, Mailchimp, Zoho...). For each key found it reports the algorithm
and size -- RFC 8301 floors RSA at 1024 bits and recommends 2048 -- and whether
the key is revoked (empty ``p=``) or in testing mode (``t=y``).

The key encoding differs by algorithm (RFC 8463): an RSA ``p=`` is a base64 DER
SubjectPublicKeyInfo, while an Ed25519 ``p=`` is the base64 of the raw 32-byte key.
"""

from __future__ import annotations

import base64
import binascii
from typing import Dict, List, Optional, Sequence, Tuple

from . import dns
from .crypto import asn1
from .models import DkimKey
from .starttls import DEFAULT_TIMEOUT

#: Common DKIM selectors to probe, since DNS does not reveal them. Curated from
#: the major mail providers rather than exhaustive.
COMMON_SELECTORS: Sequence[str] = (
    "default", "dkim", "mail", "google", "selector1", "selector2",
    "s1", "s2", "k1", "k2", "mandrill", "amazonses",
    "protonmail", "protonmail2", "protonmail3", "zoho", "sig1", "smtp",
)


def _tags(record: str) -> Dict[str, str]:
    """The ``key=value`` tags of a DKIM record, keyed lower-case."""
    tags: Dict[str, str] = {}
    for part in record.split(";"):
        stripped = part.strip()
        if "=" in stripped:
            key, value = stripped.split("=", 1)
            tags[key.strip().lower()] = value.strip()
    return tags


def _rsa_bits(spki_der: bytes) -> int:
    """The modulus size in bits of an RSA key from its DER SubjectPublicKeyInfo."""
    spki = asn1.parse(spki_der)
    # The BIT STRING's first octet is the unused-bit count (0 here); the rest is a
    # DER RSAPublicKey SEQUENCE { modulus, exponent }.
    rsa_key = asn1.parse(spki.children[1].content[1:])
    return int(rsa_key.children[0].integer()).bit_length()


def parse(selector: str, record: str) -> DkimKey:
    """Read one DKIM key record into a :class:`~.models.DkimKey`."""
    tags = _tags(record)
    key = DkimKey(selector=selector, present=True, record=record)
    key.testing = "y" in [flag.strip().lower() for flag in tags.get("t", "").split(":")]
    key.hash_algorithms = tuple(
        h.strip().lower() for h in tags.get("h", "").split(":") if h.strip()
    )

    public = tags.get("p", "")
    if public == "":
        key.revoked = True  # an empty p= revokes the key (RFC 6376 3.6.1)
        return key
    try:
        raw = base64.b64decode("".join(public.split()))
    except (binascii.Error, ValueError):
        key.error = "malformed base64 key"
        return key

    if tags.get("k", "rsa").lower() == "ed25519":
        key.key_type = "Ed25519"
        if len(raw) == 32:
            key.key_bits = 256
        else:
            # RFC 8463 3 / RFC 8032 5.1.5: an Ed25519 key is exactly 32 bytes; any other
            # length is not a usable key, so a signature under it cannot verify.
            key.error = "malformed Ed25519 key"
    else:
        key.key_type = "RSA"
        try:
            key.key_bits = _rsa_bits(raw)
        except (asn1.Asn1Error, IndexError, ValueError):
            key.error = "malformed RSA key"
    return key


def evaluate(
    domain: str,
    timeout: float = DEFAULT_TIMEOUT,
    selectors: Sequence[str] = COMMON_SELECTORS,
) -> Tuple[List[DkimKey], Optional[str]]:
    """Probe common selectors: the DKIM keys found for ``domain``, and the first selector
    lookup that failed (``selector: error``) -- a lookup without an answer is not a selector
    without a key.

    Discovery is best-effort: a domain may sign with a selector not in the list,
    so an empty result means 'none found here', not a proof that DKIM is unused.
    """
    found: List[DkimKey] = []
    failed: Optional[str] = None
    for selector in selectors:
        records, error = dns.query_txt(f"{selector}._domainkey.{domain}", timeout)
        if error is not None:
            failed = failed or f"{selector}: {error}"
            continue
        if not records:
            continue
        found.append(parse(selector, records[0]))
    return found, failed
