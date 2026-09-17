"""SPF (RFC 7208): which hosts a domain authorises to send mail as it.

SPF is a TXT record at the domain apex beginning ``v=spf1``. It lists mechanisms
(a, mx, ip4, ip6, include, all), each with a qualifier; the qualifier on the
final ``all`` decides everything not otherwise matched -- ``-all`` rejects,
``~all`` softfails, ``?all`` is neutral, and ``+all`` passes anything (which
defeats the record). This reads the record, reports that ``all`` policy and
whether the domain wrongly publishes more than one SPF record, and -- following
every ``include`` and ``redirect`` -- counts the *recursive* number of
DNS-lookup terms an evaluator would spend. RFC 7208 4.6.4 caps that total at 10:
beyond it a real receiver returns permerror and ignores the record entirely, one
of the most common (and invisible) ways an SPF record silently stops working.

Zero dependencies, like the rest of the tool.
"""

from __future__ import annotations

from typing import List, Optional, Set

from . import dns
from .models import SpfPolicy
from .starttls import DEFAULT_TIMEOUT

#: The mechanisms that cost a DNS lookup (RFC 7208 4.6.4). Each may stand bare (defaulting to
#: the current domain), carry a ``:domain-spec``, and -- for ``a``/``mx`` -- a ``/dual-cidr``.
_LOOKUP_MECHANISMS = frozenset({"include", "a", "mx", "ptr", "exists"})
#: RFC 7208 4.6.4: an evaluator must spend no more than this many DNS-lookup terms.
_LOOKUP_LIMIT = 10


def _unqualified(term: str) -> str:
    """A mechanism term with any leading qualifier (``+-~?``) stripped, lower-cased."""
    body = term[1:] if term[:1] in "+-~?" else term
    return body.lower()


def _is_lookup_term(lower: str) -> bool:
    """Whether an unqualified term is one that costs a DNS lookup. The mechanism name runs up
    to the first ``:`` (its domain-spec) or ``/`` (an ``a``/``mx`` dual-cidr-length written with
    no domain-spec, e.g. ``a/24`` or ``mx//64``), each of which still costs one lookup."""
    return lower.split(":", 1)[0].split("/", 1)[0] in _LOOKUP_MECHANISMS


def parse(record: str) -> SpfPolicy:
    """Read one ``v=spf1`` record into an :class:`~.models.SpfPolicy` (no DNS)."""
    policy = SpfPolicy(present=True, record=record)
    for term in record.split()[1:]:  # skip the 'v=spf1' version token
        qualifier = term[0] if term[:1] in "+-~?" else ""
        lower = _unqualified(term)
        if lower == "all" and not policy.all_qualifier:
            # Mechanisms match left-to-right and 'all' always matches, so the FIRST 'all' is the
            # effective terminal (RFC 7208 4.6.2/5); a later one is never reached. A bare 'all'
            # means '+all'. Recording the last would report '+all -all' as the strict '-all'.
            policy.all_qualifier = qualifier or "+"
        elif _is_lookup_term(lower):
            policy.lookup_count += 1
            if lower == "ptr" or lower.startswith("ptr:"):
                policy.uses_ptr = True
    return policy


def _redirect_target(record: str) -> Optional[str]:
    """The ``redirect=`` modifier's target domain, or ``None``. A ``redirect`` is only meaningful
    when the record carries no ``all`` (RFC 7208 6.1) -- the only case the caller uses it in."""
    for term in record.split()[1:]:
        if _unqualified(term).startswith("redirect="):
            return term.split("=", 1)[1]
    return None


def _redirected_all_qualifier(domain: str, timeout: float, seen: Set[str]) -> str:
    """The effective ``all`` qualifier a ``redirect=`` chain resolves to (RFC 7208 6.1): with no
    ``all`` of its own, a record's terminal result is that of its redirect target, recursively.
    Empty when the chain cannot be followed to an ``all`` (loop, DNS error, or a target with no
    SPF), so the caller reports the same 'no explicit all' posture as a bare record."""
    if domain.lower() in seen:
        return ""
    seen.add(domain.lower())
    records, error = dns.query_txt(domain, timeout)
    if error is not None:
        return ""
    spf = next((record for record in records if record.lower().startswith("v=spf1")), None)
    if spf is None:
        return ""
    qualifier = parse(spf).all_qualifier
    if qualifier:
        return qualifier
    target = _redirect_target(spf)
    return _redirected_all_qualifier(target, timeout, seen) if target is not None else ""


def _count_record(record: str, timeout: float, budget: List[int], broken: List[str]) -> None:
    """Add ``record``'s lookup terms to ``budget`` and recurse into include/redirect targets.

    ``budget`` is a one-element list used as a shared counter. Each ``include`` and each
    followed ``redirect`` adds one before recursing into :func:`_count_domain`, whose own
    ``> _LOOKUP_LIMIT`` guard -- reached because the count strictly rises -- bounds the
    recursion, so no explicit loop set is needed. ``broken`` collects include/redirect targets
    that resolve but publish no SPF record (a permerror).
    """
    tokens = record.split()[1:]
    has_all = any(_unqualified(term) == "all" for term in tokens)
    redirect_target = None
    for term in tokens:
        lower = _unqualified(term)
        if _is_lookup_term(lower):
            budget[0] += 1
            if lower.startswith("include:"):
                _count_domain(term.split(":", 1)[1], timeout, budget, broken)
        elif lower.startswith("redirect="):
            redirect_target = term.split("=", 1)[1]
    # A redirect is ignored when the record has an 'all' mechanism (RFC 7208 6.1), so it
    # costs no lookup then; otherwise it is followed and counts like an include.
    if redirect_target is not None and not has_all:
        budget[0] += 1
        _count_domain(redirect_target, timeout, budget, broken)


def _count_domain(domain: str, timeout: float, budget: List[int], broken: List[str]) -> None:
    """Fetch ``domain``'s SPF record and fold its lookup terms into ``budget``."""
    if budget[0] > _LOOKUP_LIMIT:
        return
    records, error = dns.query_txt(domain, timeout)
    if error is not None:
        return  # a transient DNS failure (temperror), not a permanent misconfiguration
    spf = next((record for record in records if record.lower().startswith("v=spf1")), None)
    if spf is None:
        broken.append(domain)  # resolves but publishes no SPF: a permerror (RFC 7208 5.2/6.1)
        return
    _count_record(spf, timeout, budget, broken)


def evaluate(domain: str, timeout: float = DEFAULT_TIMEOUT) -> SpfPolicy:
    """Fetch and read the domain's SPF record, expanding includes to count DNS lookups."""
    records, error = dns.query_txt(domain, timeout)
    if error is not None:
        return SpfPolicy(error=error)
    spf_records = [record for record in records if record.lower().startswith("v=spf1")]
    if not spf_records:
        return SpfPolicy(present=False)
    policy = parse(spf_records[0])
    if not policy.all_qualifier:
        # No 'all' of its own: the terminal result comes from a 'redirect=' target if present
        # (RFC 7208 6.1). Without this, a locked-down 'v=spf1 redirect=_spf.provider' (whose
        # target ends in -all) is misreported as pass-all, and a redirect to a weak target's
        # ~all/?all is never surfaced.
        target = _redirect_target(spf_records[0])
        if target is not None:
            policy.all_qualifier = _redirected_all_qualifier(target, timeout, {domain.lower()})
    if len(spf_records) > 1:
        policy.multiple_records = True
    budget = [0]
    broken: List[str] = []
    _count_record(spf_records[0], timeout, budget, broken)
    policy.recursive_lookups = budget[0]
    policy.exceeds_lookup_limit = budget[0] > _LOOKUP_LIMIT
    policy.broken_includes = tuple(sorted(set(broken)))
    return policy
