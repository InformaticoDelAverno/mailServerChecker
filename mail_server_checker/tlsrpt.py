"""SMTP TLS Reporting (RFC 8460): where to send reports about TLS delivery failures.

A TXT record at ``_smtp._tls.<domain>`` beginning ``v=TLSRPTv1`` with a ``rua=``
destination. Its presence means the domain wants to hear when a sender could not
reach it over TLS -- the feedback loop that makes MTA-STS and DANE observable, so
a downgrade or a broken certificate does not fail silently.
"""

from __future__ import annotations

from typing import Tuple

from . import dns
from .models import TlsRptPolicy
from .starttls import DEFAULT_TIMEOUT


def parse(record: str) -> TlsRptPolicy:
    """Read one ``v=TLSRPTv1`` record into a :class:`~.models.TlsRptPolicy`."""
    destinations: Tuple[str, ...] = ()
    for part in record.split(";"):
        stripped = part.strip()
        if stripped.lower().startswith("rua="):
            destinations = tuple(
                uri.strip() for uri in stripped[4:].split(",") if uri.strip()
            )
    return TlsRptPolicy(present=True, record=record, rua=destinations)


def evaluate(domain: str, timeout: float = DEFAULT_TIMEOUT) -> TlsRptPolicy:
    """Fetch and read the domain's TLS-RPT record, or report its absence."""
    records, error = dns.query_txt(f"_smtp._tls.{domain}", timeout)
    if error is not None:
        return TlsRptPolicy(error=error)
    tlsrpt_records = [record for record in records if record.lower().startswith("v=tlsrptv1")]
    if not tlsrpt_records:
        return TlsRptPolicy(present=False)
    if len(tlsrpt_records) > 1:
        # RFC 8460 3: with more than one v=TLSRPTv1 record a sender assumes the domain has no
        # TLS-RPT, so it is present-but-ineffective, not a working policy.
        return TlsRptPolicy(present=True, multiple_records=True)
    return parse(tlsrpt_records[0])
