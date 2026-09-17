"""DMARC (RFC 7489): what a domain asks receivers to do with mail that fails
authentication, and where to send the reports.

DMARC is a TXT record at ``_dmarc.<domain>`` beginning ``v=DMARC1``. The load-
bearing tag is ``p=``: ``none`` only monitors (reports, changes nothing), while
``quarantine`` and ``reject`` enforce. This reads the record and reports the
policy, the subdomain policy (``sp=``), the sampling percentage (``pct=``), the
SPF/DKIM alignment modes and the aggregate-report destinations (``rua=``).
"""

from __future__ import annotations

from typing import Dict

from . import dns
from .models import DmarcPolicy
from .starttls import DEFAULT_TIMEOUT


def _tags(record: str) -> Dict[str, str]:
    """The ``key=value`` tags of a DMARC (or similar) record, keyed lower-case."""
    tags: Dict[str, str] = {}
    for part in record.split(";"):
        stripped = part.strip()
        if "=" in stripped:
            key, value = stripped.split("=", 1)
            tags[key.strip().lower()] = value.strip()
    return tags


def parse(record: str) -> DmarcPolicy:
    """Read one ``v=DMARC1`` record into a :class:`~.models.DmarcPolicy`."""
    tags = _tags(record)
    pct_raw = tags.get("pct", "")
    return DmarcPolicy(
        present=True,
        record=record,
        policy=tags.get("p", "").lower(),
        subdomain_policy=tags.get("sp", "").lower(),
        pct=int(pct_raw) if pct_raw.isdigit() else None,
        aspf=tags.get("aspf", "").lower(),
        adkim=tags.get("adkim", "").lower(),
        rua=tuple(uri.strip() for uri in tags.get("rua", "").split(",") if uri.strip()),
    )


def evaluate(domain: str, timeout: float = DEFAULT_TIMEOUT) -> DmarcPolicy:
    """Fetch and read the domain's DMARC record, or report its absence."""
    records, error = dns.query_txt(f"_dmarc.{domain}", timeout)
    if error is not None:
        return DmarcPolicy(error=error)
    dmarc_records = [record for record in records if record.lower().startswith("v=dmarc1")]
    if not dmarc_records:
        return DmarcPolicy(present=False)
    policy = parse(dmarc_records[0])
    if len(dmarc_records) > 1:
        policy.multiple_records = True
    return policy
