"""Forward-confirmed reverse DNS (FCrDNS) for a domain's mail exchangers.

A receiving mail server routinely judges the *reverse* DNS of the IP a message
arrives from: it looks up the PTR record for the connecting address, then
forward-resolves that name and confirms the original IP is among the addresses it
points back to. A mail exchanger whose IP has no PTR, or whose PTR does not
resolve back to it, is treated as suspicious by many receivers -- its mail is
more likely to be greylisted or rejected outright. This runs the same check for
every MX host a domain publishes, so the audit surfaces a deliverability problem
that the SMTP session itself never reveals.

Zero dependencies, like the rest of the tool; it reuses the hand-built DNS client.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional, Tuple

from . import dns
from .tls.probe import DEFAULT_TIMEOUT


@dataclass
class FcrdnsAddress:
    """One address of a mail host and how its reverse DNS checks out."""

    ip: str
    ptr: str = ""
    """The PTR (reverse) name the address points to, ``""`` when none is published."""
    confirmed: bool = False
    """Whether ``ptr`` forward-resolves back to ``ip`` (the "forward-confirmed" part)."""
    lookup_error: Optional[str] = None
    """Why the reverse DNS of this address could not be established (the PTR lookup, or the
    forward lookup of its names, failed): then it is neither missing nor a mismatch."""


@dataclass
class FcrdnsHost:
    """The FCrDNS posture of one mail exchanger across every address it resolves to."""

    host: str
    addresses: List[FcrdnsAddress] = field(default_factory=list)
    error: Optional[str] = None
    lookup_error: Optional[str] = None
    """Why the host's addresses could not be looked up (every A/AAAA lookup failed): not
    "no address"."""

    @property
    def confirmed(self) -> bool:
        """True only when the host has addresses and every one is forward-confirmed."""
        return bool(self.addresses) and all(address.confirmed for address in self.addresses)


def _addresses(name: str, timeout: float) -> Tuple[List[str], Optional[str]]:
    """Every IPv4 and IPv6 address ``name`` resolves to, and the first lookup error (an
    errored family contributes none, and is not "no address of that family")."""
    ipv4, error4 = dns.query_a(name, timeout)
    ipv6, error6 = dns.query_aaaa(name, timeout)
    return ipv4 + ipv6, error4 or error6


def evaluate(host: str, timeout: float = DEFAULT_TIMEOUT) -> FcrdnsHost:
    """Resolve ``host``, and for each address confirm its reverse DNS points back.

    A host that resolves to nothing is itself broken for mail, and is reported with
    an error rather than an empty (vacuously "unconfirmed") address list. A lookup that
    failed (SERVFAIL, a timeout) proves nothing: a host whose lookups all failed carries
    ``lookup_error``, and so does an address whose reverse DNS could not be established.
    """
    ips, error = _addresses(host, timeout)
    if not ips:
        if error is not None:
            return FcrdnsHost(host=host, lookup_error=error)
        return FcrdnsHost(host=host, error="no A/AAAA records")
    addresses: List[FcrdnsAddress] = []
    for ip in ips:
        names, error = dns.query_ptr(ip, timeout)
        if not names:
            addresses.append(FcrdnsAddress(ip=ip, lookup_error=error))
            continue
        # FCrDNS holds if ANY of the IP's PTR names forward-resolves back to it (RFC 8601 / the
        # common MTA rule), not only the first: a stale first PTR alongside a live one still
        # confirms. Report a confirming name where one exists, else the first for context.
        confirming: Optional[str] = None
        forward_error: Optional[str] = None
        for name in names:
            resolved, error = _addresses(name, timeout)
            if ip in resolved:
                confirming = name
                break
            forward_error = forward_error or error
        addresses.append(FcrdnsAddress(
            ip=ip, ptr=confirming or names[0], confirmed=confirming is not None,
            lookup_error=None if confirming is not None else forward_error))
    return FcrdnsHost(host=host, addresses=addresses)
