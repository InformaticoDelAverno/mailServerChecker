"""Which addresses a scan may reach: an optional filter, held per thread.

A mail scan contacts far more than the names it was given: the MX exchangers a domain
lists, its RFC 6186 SRV services, ``mta-sts.<domain>``, its autoconfig and autodiscover
hosts, the OCSP, CRL and AIA URLs a certificate carries, and the nameservers its
delegations name. Whoever controls the DNS of the domain being scanned decides where they
point. A deployment that must not reach its own internal network (the web front end with
its private-address filter) therefore has to hold EVERY connection of the scan to the rule,
not only the targets typed in.

This module only holds the rule. The network layer (:mod:`budget`), which every socket of
a scan goes through, applies it: it resolves a name itself, refuses it when the filter
refuses ANY of its addresses (:class:`BlockedAddressError`), and connects to the address it
checked rather than to the name again, which a second resolution could answer differently
(DNS rebinding); a UDP query to a nameserver a delegation named is held to it too. With no
filter on the calling thread nothing is refused.

The filter is per thread because a process may run several scans at once with different
rules. :func:`scanner.scan` hands the calling thread's filter to each worker of its pool.
"""

from __future__ import annotations

import threading
from typing import Callable, Optional

__all__ = ["BlockedAddressError", "Refuse", "current_filter", "set_filter"]

#: Given an address (as ``getaddrinfo`` writes it), True when it must not be contacted.
Refuse = Callable[[str], bool]

_LOCAL = threading.local()


class BlockedAddressError(ConnectionRefusedError):
    """A connection the filter refused (the scanner records it as the service's error, like
    any other refused connection)."""


def set_filter(refuse: Optional[Refuse]) -> None:
    """Set (or, with None, clear) the calling thread's filter."""
    _LOCAL.refuse = refuse


def current_filter() -> Optional[Refuse]:
    """The calling thread's filter, or None when it connects without one."""
    refuse: Optional[Refuse] = getattr(_LOCAL, "refuse", None)
    return refuse
