"""BIMI (Brand Indicators for Message Identification): a verified brand logo.

A TXT record at ``default._bimi.<domain>`` beginning ``v=BIMI1``, with an ``l=`` URL
for the SVG logo and, when the mark is verified, an ``a=`` URL for the Verified Mark
Certificate. BIMI is an anti-impersonation signal -- a receiver that shows the logo is
telling the reader the mail really is from the brand -- but it only takes effect on top
of an *enforced* DMARC policy, so a BIMI record over a ``p=none`` domain does nothing.
"""

from __future__ import annotations

from . import dns
from .models import BimiPolicy
from .starttls import DEFAULT_TIMEOUT


def parse(record: str) -> BimiPolicy:
    """Read one ``v=BIMI1`` record into a :class:`~.models.BimiPolicy`."""
    location = ""
    authority = ""
    for part in record.split(";"):
        stripped = part.strip()
        if stripped.lower().startswith("l="):
            location = stripped[2:].strip()
        elif stripped.lower().startswith("a="):
            authority = stripped[2:].strip()
    return BimiPolicy(present=True, record=record, location=location, authority=authority)


def evaluate(domain: str, timeout: float = DEFAULT_TIMEOUT) -> BimiPolicy:
    """Fetch and read the domain's BIMI record (the ``default`` selector), or its absence."""
    records, error = dns.query_txt(f"default._bimi.{domain}", timeout)
    if error is not None:
        return BimiPolicy(error=error)
    bimi_records = [record for record in records if record.lower().startswith("v=bimi1")]
    if not bimi_records:
        return BimiPolicy(present=False)
    return parse(bimi_records[0])
