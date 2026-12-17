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

import ipaddress
import re
from typing import List, Optional, Set

from . import dns
from .models import SpfPolicy
from .starttls import DEFAULT_TIMEOUT

#: The mechanisms that cost a DNS lookup (RFC 7208 4.6.4). Each may stand bare (defaulting to
#: the current domain), carry a ``:domain-spec``, and -- for ``a``/``mx`` -- a ``/dual-cidr``.
_LOOKUP_MECHANISMS = frozenset({"include", "a", "mx", "ptr", "exists"})
#: RFC 7208 4.6.4: an evaluator must spend no more than this many DNS-lookup terms.
_LOOKUP_LIMIT = 10

#: The widest ranges a passing ``ip4``/``ip6`` term (or an ``a``/``mx`` prefix length) may
#: authorise before it stops being a sender list and becomes "anybody": a /8 is sixteen
#: million addresses, a /16 of IPv6 is a sizeable share of the routed Internet. A term this
#: wide passes mail from hosts the domain cannot own, which is what ``+all`` does (RFC 7208
#: 5.6).
_WIDEST_IP4_PREFIX = 8
_WIDEST_IP6_PREFIX = 16


#: The ``/ip4-cidr-length`` and ``//ip6-cidr-length`` an ``a``/``mx`` term may end in (RFC 7208
#: 5.3, 5.4, 5.6: ``dual-cidr-length``). ASCII digits only: ``str.isdigit`` would take ``/²``.
_DUAL_CIDR = re.compile(r"(?:/([0-9]{1,3}))?(?://([0-9]{1,3}))?\Z", re.ASCII)


def _cidr_mechanism(lower: str) -> Optional[re.Match[str]]:
    """For an unqualified ``a``/``mx`` term, the match of its trailing dual-cidr-length (which
    may be empty, for a bare ``a``), else ``None``."""
    if lower.split(":", 1)[0].split("/", 1)[0] not in ("a", "mx"):
        return None
    return _DUAL_CIDR.search(lower)


def _too_wide(length: Optional[str], widest: int) -> bool:
    """Whether a written prefix length authorises a range at least as wide as ``widest``. An
    absent one is the full address (RFC 7208 5.6: /32, /128), never wide."""
    return length is not None and int(length) <= widest


def _wide_range(term: str) -> Optional[str]:
    """The term itself when it is a PASSING mechanism that matches a range wider than the limits
    above, else ``None``: ``ip4:0.0.0.0/0``, ``+ip6:::/0``, and an ``a``/``mx`` with such a
    prefix length (``a/0``, ``mx:example.com/8``, ``a//0``). RFC 7208 5.3/5.4 compare the
    sender against the name's addresses *under that prefix*, so ``a/0`` passes every IPv4
    sender as soon as the name has one address -- the same "anybody" as ``ip4:0.0.0.0/0``. A
    malformed network is not this module's to judge (a receiver returns permerror for it) and
    is not reported here."""
    if term[:1] in "-~?":
        return None
    lower = _unqualified(term)
    for name, widest in (("ip4:", _WIDEST_IP4_PREFIX), ("ip6:", _WIDEST_IP6_PREFIX)):
        if lower.startswith(name):
            try:
                network = ipaddress.ip_network(lower[len(name):], strict=False)
            except ValueError:
                return None
            return term if network.prefixlen <= widest else None
    cidr = _cidr_mechanism(lower)
    if cidr is None:
        return None
    ip4, ip6 = cidr.groups()
    if (ip4 is not None and int(ip4) > 32) or (ip6 is not None and int(ip6) > 128):
        return None  # an out-of-range length is a permerror (RFC 7208 5.6), not a range
    wide = _too_wide(ip4, _WIDEST_IP4_PREFIX) or _too_wide(ip6, _WIDEST_IP6_PREFIX)
    return term if wide else None


def narrowed(term: str) -> Optional[str]:
    """A too-wide ``a``/``mx`` term with the offending prefix length(s) removed -- ``a/0`` ->
    ``a``, ``mx:h.example/0//64`` -> ``mx:h.example//64`` -- so a suggested record keeps the
    host it names, at its own addresses, instead of dropping it. ``None`` for any other term
    (a wide ``ip4``/``ip6`` range or a pass-all ``include`` has nothing narrower to keep)."""
    cidr = _cidr_mechanism(_unqualified(term))
    if cidr is None:
        return None
    ip4, ip6 = cidr.groups()
    # The match is on the lower-cased body; the cidr is ASCII digits and slashes, so its
    # length is the same in the term as written, and the name keeps its own spelling.
    base = term[: len(term) - (cidr.end() - cidr.start())]
    keep4 = f"/{ip4}" if ip4 is not None and not _too_wide(ip4, _WIDEST_IP4_PREFIX) else ""
    keep6 = f"//{ip6}" if ip6 is not None and not _too_wide(ip6, _WIDEST_IP6_PREFIX) else ""
    return base + keep4 + keep6


def live_terms(record: str) -> List[str]:
    """The record's terms an evaluator can reach: up to and including the FIRST ``all``.
    Mechanisms match left to right and ``all`` always matches (RFC 7208 4.6.2, 5.1), so
    anything after it is never evaluated -- it neither authorises a sender nor costs a DNS
    lookup (4.6.4 counts the lookups an evaluation makes). Modifiers after it do not matter
    either: ``redirect=`` is ignored beside an ``all`` (6.1)."""
    terms = record.split()[1:]  # skip the 'v=spf1' version token
    for index, term in enumerate(terms):
        if _unqualified(term) == "all":
            return terms[: index + 1]
    return terms


def _unqualified(term: str) -> str:
    """A mechanism term with any leading qualifier (``+-~?``) stripped, lower-cased."""
    body = term[1:] if term[:1] in "+-~?" else term
    return body.lower()


def _is_lookup_term(lower: str) -> bool:
    """Whether an unqualified term is one that costs a DNS lookup. The mechanism name runs up
    to the first ``:`` (its domain-spec) or ``/`` (an ``a``/``mx`` dual-cidr-length written with
    no domain-spec, e.g. ``a/24`` or ``mx//64``), each of which still costs one lookup."""
    return lower.split(":", 1)[0].split("/", 1)[0] in _LOOKUP_MECHANISMS


#: RFC 7208 12: a macro-expand (``%{d}``, ``%{ir}``, ``%{l1r-}``...) or one of ``%%``, ``%_``,
#: ``%-``; anything else after a ``%`` is a syntax error.
_MACRO_EXPAND = re.compile(r"%\{[slodiphcrtvSLODIPHCRTV][0-9]*[rR]?[-.+,/_=]*\}|%[%_-]", re.ASCII)
#: macro-literal: a visible character other than ``%`` (RFC 7208 7.1).
_MACRO_LITERAL = re.compile(r"[\x21-\x24\x26-\x7e]", re.ASCII)
#: toplabel (RFC 7208 7.1, from RFC 3696 2): letters and digits with one letter at least, or
#: with inner hyphens.
_TOPLABEL = re.compile(
    r"(?:[A-Za-z0-9]*[A-Za-z][A-Za-z0-9]*|[A-Za-z0-9]+-[A-Za-z0-9-]*[A-Za-z0-9])\Z", re.ASCII)
#: An unknown modifier's name (RFC 7208 12): it is ignored, but must be well formed.
_MODIFIER_NAME = re.compile(r"[A-Za-z][A-Za-z0-9._-]*\Z", re.ASCII)
#: The prefix lengths of ip4/ip6 and of a/mx (RFC 7208 12: no leading zero; 0-32 and 0-128).
_IP4_CIDR = re.compile(r"(?:/(0|[1-9][0-9]?))?\Z", re.ASCII)
_IP6_CIDR = re.compile(r"(?:/(0|[1-9][0-9]{0,2}))?\Z", re.ASCII)
_STRICT_DUAL_CIDR = re.compile(r"(?:/(0|[1-9][0-9]?))?(?://(0|[1-9][0-9]{0,2}))?\Z", re.ASCII)


def _macro_string(text: str) -> bool:
    """Whether ``text`` is a macro-string: macro-expands and macro-literals (RFC 7208 7.1)."""
    position = 0
    while position < len(text):
        match = _MACRO_EXPAND.match(text, position) or _MACRO_LITERAL.match(text, position)
        if match is None:
            return False
        position = match.end()
    return True


def _domain_spec(text: str) -> bool:
    """Whether ``text`` is a domain-spec (RFC 7208 7.1): a macro-string that ends in a macro
    expansion or in ``.`` and a top label (an optional final dot allowed)."""
    if not text or not _macro_string(text):
        return False
    if text.endswith("}"):
        return True
    name = text[:-1] if text.endswith(".") else text
    head, dot, last = name.rpartition(".")
    return bool(dot) and bool(_TOPLABEL.match(last)) and not head.endswith(".")


def _ip_network(value: str, version: int) -> bool:
    """An ip4-network/ip6-network with its optional prefix length, in range (RFC 7208 5.6)."""
    address, slash, length = value.partition("/")
    cidr = (_IP4_CIDR if version == 4 else _IP6_CIDR).match(slash + length)
    if cidr is None or (length and int(length) > (32 if version == 4 else 128)):
        return False
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return False
    return parsed.version == version


def _mechanism_problem(body: str) -> bool:
    """Whether an unqualified, lower-cased mechanism is malformed (RFC 7208 5, 12)."""
    name, colon, argument = body.partition(":")
    name, slash, cidr = name.partition("/")
    if name == "all":
        return bool(colon or slash)
    if name in ("include", "exists"):
        return bool(slash) or not colon or not _domain_spec(argument)
    if name == "ptr":
        return bool(slash) or (bool(colon) and not _domain_spec(argument))
    if name in ("ip4", "ip6"):
        return bool(slash) or not colon or not _ip_network(argument, int(name[2]))
    if name in ("a", "mx"):
        if colon:
            argument, slash, cidr = argument.partition("/")
            if not _domain_spec(argument):
                return True
        lengths = _STRICT_DUAL_CIDR.match(slash + cidr)
        if lengths is None:
            return True
        ip4, ip6 = lengths.groups()
        return (ip4 is not None and int(ip4) > 32) or (ip6 is not None and int(ip6) > 128)
    return True  # an unknown mechanism (RFC 7208 5)


def syntax_errors(record: str) -> List[str]:
    """The terms of a ``v=spf1`` record that are syntax errors (RFC 7208 4.6, 12): an unknown
    mechanism, one missing the domain-spec it needs (``include``, ``exists``) or with a
    malformed one, an ``ip4``/``ip6`` network that is not one or a prefix length out of range,
    a malformed modifier, and ``redirect=``/``exp=`` written more than once (6). RFC 7208 4.6:
    with any of these ANYWHERE in the record -- after an ``all`` too -- check_host() returns
    permerror at once, so receivers ignore the record entirely."""
    errors: List[str] = []
    seen: Set[str] = set()
    for term in record.split()[1:]:
        name, equals, value = term.partition("=")
        if equals and ":" not in name and "/" not in name:
            lower = name.lower()
            if not _MODIFIER_NAME.match(name) or not (
                    _domain_spec(value) if lower in ("redirect", "exp") else _macro_string(value)):
                errors.append(term)
            elif lower in ("redirect", "exp"):
                if lower in seen:
                    errors.append(term)
                seen.add(lower)
            continue
        if _mechanism_problem(_unqualified(term)):
            errors.append(term)
    return errors


def parse(record: str) -> SpfPolicy:
    """Read one ``v=spf1`` record into an :class:`~.models.SpfPolicy` (no DNS)."""
    policy = SpfPolicy(present=True, record=record, syntax_errors=syntax_errors(record))
    for term in live_terms(record):
        qualifier = term[0] if term[:1] in "+-~?" else ""
        lower = _unqualified(term)
        if lower == "all":
            # The first 'all' is the effective terminal (RFC 7208 4.6.2/5) and the last live
            # term. A bare 'all' means '+all'. Recording a later one would report '+all -all'
            # as the strict '-all', and counting the terms after it would charge lookups and
            # raise SPF-PASS-ALL for mechanisms no receiver evaluates ('-all ip4:0.0.0.0/0').
            policy.all_qualifier = qualifier or "+"
            continue
        if _is_lookup_term(lower):
            policy.lookup_count += 1
            if lower == "ptr" or lower.startswith("ptr:"):
                policy.uses_ptr = True
        # Not elif: an 'a'/'mx' with a /0 costs a lookup AND passes everyone.
        if _wide_range(term) is not None:
            policy.passes_everyone.append(term)
    return policy


def passes_everyone(policy: SpfPolicy) -> bool:
    """Whether the record authorises any sender: a ``+all`` (its own or a redirect's), a
    passing range wider than a /8 (IPv4) or /16 (IPv6), or a passing ``include`` of a record
    that itself passes everyone (RFC 7208 5.2: the include then matches for any sender)."""
    return policy.all_qualifier == "+" or bool(policy.passes_everyone)


def _redirect_target(record: str) -> Optional[str]:
    """The ``redirect=`` modifier's target domain, or ``None``. A ``redirect`` is only meaningful
    when the record carries no ``all`` (RFC 7208 6.1) -- the only case the caller uses it in.
    The first one: a second is a syntax error (6), reported as such, and every reader of the
    record names the same target."""
    for term in record.split()[1:]:
        if _unqualified(term).startswith("redirect="):
            return term.split("=", 1)[1]
    return None


def _redirected_all_qualifier(domain: str, timeout: float, seen: Set[str]) -> str:
    """The effective ``all`` qualifier a ``redirect=`` chain resolves to (RFC 7208 6.1): with no
    ``all`` of its own, a record's terminal result is that of its redirect target, recursively.
    Empty when the chain cannot be followed to an ``all`` (loop, DNS error, or a target with no
    SPF), so the caller reports the same 'no explicit all' posture as a bare record -- unless a
    lookup of the chain failed, which :func:`_count_domain` records (``lookup_errors``) and which
    then keeps the empty qualifier from being read as Neutral (R4-03)."""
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


def _count_record(record: str, timeout: float, budget: List[int], broken: List[str],
                  everyone: Optional[List[str]], malformed: List[str],
                  failed: List[str]) -> bool:
    """Add ``record``'s lookup terms to ``budget`` and recurse into include/redirect targets.

    ``budget`` is a one-element list used as a shared counter. Each ``include`` and each
    followed ``redirect`` adds one before recursing into :func:`_count_domain`, whose own
    ``> _LOOKUP_LIMIT`` guard -- reached because the count strictly rises -- bounds the
    recursion, so no explicit loop set is needed. ``broken`` collects include/redirect targets
    that resolve but publish no SPF record (a permerror); ``malformed`` the terms of their
    records that are syntax errors (a permerror of the target, so of the whole evaluation,
    RFC 7208 5.2), each as ``domain: term``; ``failed`` the include/redirect targets whose lookup
    got no answer (SERVFAIL, a timeout), each as ``domain: error`` -- a temperror (RFC 7208 5.2),
    so the record is not evaluated, never read as passing or failing (R4-03).

    Returns whether the record passes every sender (:func:`passes_everyone`, followed through
    its includes); ``everyone`` collects the passing ``include:`` terms whose target does.
    """
    tokens = live_terms(record)
    own = parse(record)
    has_all = bool(own.all_qualifier)
    redirect_target = _redirect_target(record)
    passes = passes_everyone(own)
    for term in tokens:
        lower = _unqualified(term)
        if _is_lookup_term(lower):
            budget[0] += 1
            if lower.startswith("include:"):
                included = _count_domain(term.split(":", 1)[1], timeout, budget, broken,
                                         malformed, failed)
                if included and term[:1] not in "-~?":
                    passes = True
                    if everyone is not None:
                        everyone.append(term)
    # A redirect is ignored when the record has an 'all' mechanism (RFC 7208 6.1), so it
    # costs no lookup then; otherwise it is followed and counts like an include.
    if redirect_target is not None and not has_all:
        budget[0] += 1
        passes = _count_domain(redirect_target, timeout, budget, broken, malformed,
                               failed) or passes
    return passes


def _count_domain(domain: str, timeout: float, budget: List[int], broken: List[str],
                  malformed: List[str], failed: List[str]) -> bool:
    """Fetch ``domain``'s SPF record and fold its lookup terms into ``budget``; whether that
    record passes every sender."""
    if budget[0] > _LOOKUP_LIMIT:
        return False
    records, error = dns.query_txt(domain, timeout)
    if error is not None:
        # A temperror (RFC 7208 5.2): what this target says is not known -- recorded, so the
        # record is reported as not evaluated rather than as passing (or failing) everyone.
        failed.append(f"{domain}: {error}")
        return False
    spf = next((record for record in records if record.lower().startswith("v=spf1")), None)
    if spf is None:
        broken.append(domain)  # resolves but publishes no SPF: a permerror (RFC 7208 5.2/6.1)
        return False
    malformed.extend(f"{domain}: {term}" for term in syntax_errors(spf))
    return _count_record(spf, timeout, budget, broken, None, malformed, failed)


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
    everyone: List[str] = []
    malformed: List[str] = []
    failed: List[str] = []
    passes = _count_record(spf_records[0], timeout, budget, broken, everyone, malformed, failed)
    policy.lookup_errors = list(dict.fromkeys(failed))
    policy.syntax_errors.extend(term for term in malformed if term not in policy.syntax_errors)
    policy.passes_everyone.extend(everyone)
    if passes and not passes_everyone(policy):
        # Only a redirect is left to explain it: its target passes everyone.
        policy.passes_everyone.append(f"redirect={_redirect_target(spf_records[0])}")
    policy.recursive_lookups = budget[0]
    policy.exceeds_lookup_limit = budget[0] > _LOOKUP_LIMIT
    policy.broken_includes = tuple(sorted(set(broken)))
    return policy
