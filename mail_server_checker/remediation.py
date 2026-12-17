"""The translated text of a finding, looked up by its identifier.

A finding is only useful when it says what is wrong and what to do, in the reader's
language. The engines that raise findings (the endpoint assessment, the domain-policy
checks, the DNS-side checks, the active probes, the plugin runner) build them where the
evidence is, and this is the one place they turn a finding id into its words:
``MESSAGES["fnd.<ID>.title"]``, ``.description`` and ``.remediation``, each formatted
with the finding's own values. A field whose key is missing comes back empty, never the
raw key -- a report shows a fix or shows nothing, not a placeholder.

It also does the reverse, for :mod:`reanalysis`: :func:`restate` takes a finding's
**already-written** text -- the words a scan recorded, in the language that scan ran in --
and says it again in the reader's language. A reanalysis carries some findings over from
the stored report instead of raising them again, and a carried finding whose identifier the
catalogue knows must read like every other one: quoting it in English inside a Spanish
report is not honesty, it is a gap. The recovery is the same trick the plugin runner uses on
its evidence -- match the recorded text against the catalogue's own template to get the
values back, then format the other language's template with them -- so nothing is invented.
"""

from __future__ import annotations

import re
from string import Formatter
from typing import Dict, List, Optional, Pattern, Sequence, Tuple

from .i18n import DEFAULT_LANGUAGE, Translator
from .messages import MESSAGES
from .models import Finding, Severity

_DEFAULT = Translator(DEFAULT_LANGUAGE, MESSAGES)

#: How seriously the tool takes each catalogued finding, by identifier.
#:
#: The severity travels with the finding at the place it is raised, because that is where
#: the evidence is and where a reader of the engine expects to see it. This table does not
#: replace it: it is the same figure gathered in one place, for the reader who asks what an
#: identifier means without running a scan (``--explain``), where there is no finding to
#: carry it. ``tests/test_explain.py`` holds every entry against the call sites and every
#: call site against an entry, so the two cannot drift apart in silence.
#:
#: The class findings (``protocol-weak``, ``cipher-insecure``...) are raised with the
#: identifier built from the class and the policy category, and their severity follows that
#: category: ``insecure`` is HIGH, ``weak`` is MEDIUM.
CATALOGUE_SEVERITY: Dict[str, Severity] = {
    "AUTOCONFIG-CLEARTEXT": Severity.HIGH,
    "AUTOCONFIG-PLAIN-SOCKET": Severity.HIGH,
    "AUTODISCOVER-HTTP-REDIRECT": Severity.INFO,
    "AUTODISCOVER-SRV-CLEARTEXT": Severity.LOW,
    "BIMI-INEFFECTIVE": Severity.LOW,
    "BIMI-INSECURE-URL": Severity.LOW,
    "BIMI-NO-VMC": Severity.INFO,
    "CAA-FORBIDS-ISSUANCE": Severity.HIGH,
    "CAA-FORBIDS-WILDCARD": Severity.HIGH,
    "CAA-NOT-DNSSEC": Severity.LOW,
    "CCS-INJECTION": Severity.HIGH,
    "CERT-EXPIRING-SOON": Severity.LOW,
    "CERT-RSA-EXPONENT": Severity.LOW,
    "CERT-INCOMPLETE-CHAIN": Severity.LOW,
    "CERT-OTHER-CHAINS": Severity.INFO,
    "CERT-OTHER-EXPIRING-SOON": Severity.LOW,
    "CERT-UNREADABLE": Severity.HIGH,
    "CERT-REVOKED": Severity.HIGH,
    "CERT-BAD-SIGNATURE": Severity.HIGH,
    "CERT-REVOCATION-UNKNOWN": Severity.LOW,
    "signature-sha1-on-request": Severity.LOW,
    "CERT-INTERMEDIATE-NO-KEYCERTSIGN": Severity.MEDIUM,
    "CERT-PATH-LENGTH-EXCEEDED": Severity.MEDIUM,
    "CERT-WEAK-INTERMEDIATE": Severity.MEDIUM,
    "CLIENT-RENEGOTIATION": Severity.LOW,
    "DANE-MISMATCH": Severity.HIGH,
    "DANE-NOT-DNSSEC": Severity.MEDIUM,
    "DANE-TLS-UNAVAILABLE": Severity.HIGH,
    "DANE-TLSA-FULL-MATCH": Severity.INFO,
    "DANE-TLSA-PKIX-USAGE": Severity.LOW,
    "DANE-UNVERIFIED": Severity.INFO,
    "DANE-LOOKUP-FAILED": Severity.INFO,
    "CAA-LOOKUP-FAILED": Severity.INFO,
    "PROVISIONING-LOOKUP-FAILED": Severity.INFO,
    "DOMAIN-LOOKUP-FAILED": Severity.INFO,
    "DKIM-INVALID": Severity.MEDIUM,
    "DKIM-NONE": Severity.LOW,
    "DKIM-REVOKED": Severity.MEDIUM,
    "DKIM-SHORT-KEY": Severity.LOW,
    "DKIM-TESTING": Severity.LOW,
    "DKIM-WEAK": Severity.MEDIUM,
    "DKIM-WEAK-HASH": Severity.MEDIUM,
    "DMARC-EXTERNAL-RUA-UNAUTHORIZED": Severity.LOW,
    "DMARC-INVALID": Severity.MEDIUM,
    "DMARC-MISSING": Severity.MEDIUM,
    "DMARC-MULTIPLE": Severity.MEDIUM,
    "DMARC-NO-RUA": Severity.LOW,
    "DMARC-NONE": Severity.LOW,
    "DMARC-PARTIAL": Severity.MEDIUM,
    "DMARC-RUA-INVALID": Severity.LOW,
    "DMARC-SUBDOMAIN-UNPROTECTED": Severity.MEDIUM,
    "DNSSEC-BROKEN": Severity.HIGH,
    "DNSSEC-UNSIGNED": Severity.LOW,
    "DNSSEC-WEAK-ALGORITHM": Severity.MEDIUM,
    "DNSSEC-UNVERIFIED": Severity.INFO,
    "DNSSEC-WEAK-DS-DIGEST": Severity.MEDIUM,
    "FCRDNS-MISMATCH": Severity.LOW,
    "FCRDNS-NO-PTR": Severity.LOW,
    "HEARTBLEED": Severity.CRITICAL,
    "IMAP-CLEARTEXT-LOGIN": Severity.MEDIUM,
    "INSECURE-RENEGOTIATION": Severity.HIGH,
    "LOGJAM": Severity.HIGH,
    "MANAGESIEVE-CLEARTEXT-AUTH": Severity.MEDIUM,
    "MTASTS-INVALID": Severity.MEDIUM,
    "MTASTS-MISSING": Severity.LOW,
    "MTASTS-MULTIPLE": Severity.MEDIUM,
    "MTASTS-MX-MISMATCH": Severity.MEDIUM,
    "MTASTS-NOT-ENFORCE": Severity.LOW,
    "MTASTS-POLICY-CERT-INVALID": Severity.HIGH,
    "MTASTS-SHORT-MAXAGE": Severity.LOW,
    "MTASTS-UNREACHABLE": Severity.MEDIUM,
    "MX-IP-LITERAL": Severity.LOW,
    "MX-NO-ADDRESS": Severity.MEDIUM,
    "MX-NULL": Severity.INFO,
    "MX-POINTS-TO-CNAME": Severity.LOW,
    "MX-PRIVATE-IP": Severity.LOW,
    "NO-STARTTLS": Severity.HIGH,
    "OCSP-MUST-STAPLE-VIOLATED": Severity.HIGH,
    "OCSP-STAPLE-INVALID": Severity.MEDIUM,
    "OPEN-RELAY": Severity.CRITICAL,
    "PLUGIN-ERROR": Severity.INFO,
    "PLUGIN-UNDETERMINED": Severity.INFO,
    "POP3-CLEARTEXT-LOGIN": Severity.MEDIUM,
    "ROBOT": Severity.HIGH,
    "SCAN-INCOMPLETE": Severity.HIGH,
    "SMTP-AUTH-CLEARTEXT": Severity.MEDIUM,
    "SMTP-EXPN-ENABLED": Severity.LOW,
    "SMTP-VRFY-ENABLED": Severity.LOW,
    "SPF-INCLUDE-BROKEN": Severity.MEDIUM,
    "SPF-PERMERROR": Severity.MEDIUM,
    "DNS-LOOKUP-FAILED": Severity.INFO,
    "FCRDNS-LOOKUP-FAILED": Severity.INFO,
    "SPF-LOOKUPS": Severity.MEDIUM,
    "SPF-MISSING": Severity.MEDIUM,
    "SPF-MULTIPLE": Severity.MEDIUM,
    "SPF-NEUTRAL": Severity.LOW,
    "SPF-PASS-ALL": Severity.HIGH,
    "SPF-PTR": Severity.LOW,
    "SPF-SOFTFAIL": Severity.LOW,
    "SRV-CLEARTEXT-ADVERTISED": Severity.INFO,
    "SSLV2-EXPORT-CIPHERS": Severity.HIGH,
    "STARTTLS-BROKEN": Severity.HIGH,
    "STARTTLS-INJECTION": Severity.HIGH,
    "TLS-0RTT-ENABLED": Severity.LOW,
    "TLS-COMPRESSION": Severity.HIGH,
    "TLS-GREASE-INTOLERANT": Severity.LOW,
    "TLS-INSECURE-RENEGOTIATION": Severity.MEDIUM,
    "TLS-NO-CIPHER-PREFERENCE": Severity.LOW,
    "TLS-NO-DOWNGRADE-SENTINEL": Severity.LOW,
    "TLS-NO-ENCRYPT-THEN-MAC": Severity.LOW,
    "TLS-NO-EXTENDED-MASTER-SECRET": Severity.LOW,
    "TLS-NO-FALLBACK-SCSV": Severity.LOW,
    "TLSRPT-MISSING": Severity.INFO,
    "TLSRPT-MULTIPLE": Severity.LOW,
    "TLSRPT-NO-RUA": Severity.INFO,
    "TLSRPT-RUA-INVALID": Severity.LOW,
    "WEAK-DH": Severity.MEDIUM,
    "WEAK-SASL-MECHANISM": Severity.LOW,
    "certificate-insecure": Severity.HIGH,
    "certificate-weak": Severity.MEDIUM,
    "cipher-insecure": Severity.HIGH,
    "cipher-unknown": Severity.MEDIUM,
    "cipher-weak": Severity.MEDIUM,
    "group-insecure": Severity.HIGH,
    "group-unknown": Severity.MEDIUM,
    "group-weak": Severity.MEDIUM,
    "protocol-insecure": Severity.HIGH,
    "protocol-unknown": Severity.MEDIUM,
    "protocol-weak": Severity.MEDIUM,
    "signature-insecure": Severity.HIGH,
    "signature-unknown": Severity.MEDIUM,
    "signature-weak": Severity.MEDIUM,
}

#: A field whose wording a number governs is catalogued twice, ``<field>_one`` for a count of
#: one and ``<field>_many`` for the rest, and the count picks between them. A single template
#: with a parenthesised "(s)" in it would be a calque of English and would read as machine
#: output; the sentence the reader gets has to be a sentence somebody wrote.
_COUNT_SUFFIX = ("_one", "_many")


def _field_keys(finding_id: str, field: str, count: Optional[int]) -> Tuple[str, ...]:
    """The catalogue keys to try for one field, most specific first: the count-governed
    variant when there is a count, then the plain field for the fields no number governs."""
    plain = f"fnd.{finding_id}.{field}"
    if count is None:
        return (plain,)
    return (f"{plain}{_COUNT_SUFFIX[0] if count == 1 else _COUNT_SUFFIX[1]}", plain)


def finding_text(
    t: Optional[Translator], finding_id: str, field: str, *,
    count: Optional[int] = None, **kwargs: object,
) -> str:
    """One text field (``title``, ``description``, ``remediation``...) of ``finding_id``,
    or ``""`` when the catalog has none.

    ``t`` is the run's translator (``None`` falls back to English, for callers that
    have no language in hand); ``kwargs`` fill the message's placeholders. ``count`` is
    the number the sentence is about, for a finding whose wording it governs: it selects
    the ``_one``/``_many`` entry, falling back to the plain field for the fields of the
    same finding that say the same thing however many there are.
    """
    translator = t or _DEFAULT
    for key in _field_keys(finding_id, field, count):
        text = translator(key, **kwargs)
        if text != key:
            return text
    return ""


def make_finding(
    t: Optional[Translator], finding_id: str, severity: Severity, *,
    items: Sequence[str] = (), references: Sequence[str] = (),
    count: Optional[int] = None, **kwargs: object,
) -> Finding:
    """A finding whose title, description and remediation come from the catalog under
    ``fnd.<finding_id>.*``, every field formatted with ``kwargs``.

    ``count`` names how many the finding is about when that governs the wording (how many
    days are left, how many certificates follow), so each field is taken from its ``_one``
    or ``_many`` entry.
    """
    return Finding(
        id=finding_id,
        severity=severity,
        title=finding_text(t, finding_id, "title", count=count, **kwargs),
        description=finding_text(t, finding_id, "description", count=count, **kwargs),
        remediation=finding_text(t, finding_id, "remediation", count=count, **kwargs),
        items=list(items),
        references=list(references),
    )


# --------------------------------------------------------------------------- #
# Saying a recorded finding again, in the reader's language
# --------------------------------------------------------------------------- #

#: Where one field of a finding can be catalogued: under the engine catalogue, and -- for a
#: builtin plugin, whose findings carry the plugin's id -- under the plugin overlay, where a
#: finding's title is spelled ``name``.
_PLUGIN_FIELD = {"title": "name"}


def _keys(finding_id: str, field: str) -> Tuple[str, ...]:
    """Every catalogue entry one field of a finding can have been written from: the engine
    catalogue's plain entry and its two count-governed variants, then the plugin overlay's.
    A recorded sentence is matched against all of them, so the singular a run wrote reads
    back as the singular of the other language."""
    plain = f"fnd.{finding_id}.{field}"
    return (plain, f"{plain}{_COUNT_SUFFIX[0]}", f"{plain}{_COUNT_SUFFIX[1]}",
            f"plg.{finding_id}.{_PLUGIN_FIELD.get(field, field)}")


def catalogued(finding_id: str) -> bool:
    """Whether this tool has words of its own for ``finding_id``.

    True for anything the engines or the builtin plugins raise. False for a finding only a
    third-party plugin knows about: its words belong to that plugin and this catalogue has
    no way to say them in another language, so a reanalysis quotes them instead.
    """
    return any(key in MESSAGES for key in _keys(finding_id, "title"))


_PATTERNS: Dict[str, Optional[Pattern[str]]] = {}


def _template_pattern(template: str) -> Optional[Pattern[str]]:
    """A regex matching what ``template`` formats to, capturing each placeholder's value.

    ``None`` when the template cannot be read back unambiguously: a positional or attribute
    field, or two placeholders with no literal between them (``{a}{b}``), where the split
    between the two values would be a guess. Guessing is the one thing this must not do --
    a wrong value put back into the other language's sentence is a fabricated report line.
    """
    if template in _PATTERNS:
        return _PATTERNS[template]
    parts: list = []
    names: list = []
    pattern: Optional[Pattern[str]] = None
    for literal, field, _spec, _conversion in Formatter().parse(template):
        parts.append(re.escape(literal))
        if field is None:
            continue
        if not field.isidentifier() or (names and not literal):
            break  # unreadable back: leave `pattern` None
        if field in names:
            parts.append(f"(?P={field})")
        else:
            names.append(field)
            parts.append(f"(?P<{field}>.+?)")
    else:
        pattern = re.compile("".join(parts), re.DOTALL)
    _PATTERNS[template] = pattern
    return pattern


def _say(t: Optional[Translator], key: str, recorded: str) -> Optional[str]:
    """``recorded`` said through catalogue entry ``key``, or ``None`` when it is not that
    entry's sentence. Every language of the entry is tried as the source, so a report
    recorded in Spanish is read back just as well as one recorded in English."""
    entry = MESSAGES.get(key)
    if entry is None:
        return None
    for template in entry.values():
        pattern = _template_pattern(template)
        if pattern is None:
            continue
        match = pattern.fullmatch(recorded)
        if match is not None:
            return (t or _DEFAULT)(key, **match.groupdict())
    return None


def retranslate(
    t: Optional[Translator], finding_id: str, field: str, recorded: str,
) -> Optional[str]:
    """``recorded`` -- one field of a finding, as some earlier run wrote it -- said again in
    ``t``'s language, or ``None`` when it cannot be.

    A text that matches no template is left to the caller: the catalogue's wording has moved
    since, and the recorded sentence is then the only true record of what that run said.
    """
    for key in _keys(finding_id, field):
        said = _say(t, key, recorded)
        if said is not None:
            return said
    return None


#: Every evidence phrase the catalogue can say, tried against a recorded evidence line. The
#: whole set rather than only the finding's own, because an engine may reuse another
#: finding's phrase (the weak-DH finding carries the Logjam probe's own words). Matching is
#: anchored on the full line, so a phrase that is not the right one simply does not match.
_EVIDENCE_KEYS: Tuple[str, ...] = tuple(
    key for key in MESSAGES
    if key.startswith("fnd.") and key.rsplit(".", 1)[1].startswith("evidence")
)


def restate_items(
    t: Optional[Translator], finding_id: str, items: Sequence[str],
) -> List[str]:
    """A recorded finding's evidence lines in the reader's language wherever the catalogue
    has the phrase. Anything else -- an algorithm name, a host, a fingerprint -- is data and
    is left exactly as the wire spelled it."""
    said: List[str] = []
    for item in items:
        for key in (f"fnd.{finding_id}.evidence", *_EVIDENCE_KEYS):
            translated = _say(t, key, item)
            if translated is not None:
                item = translated
                break
        said.append(item)
    return said


def restate(t: Optional[Translator], finding_id: str, fields: Dict[str, str]) -> Dict[str, str]:
    """A recorded finding's text fields in the reader's language, keyed by catalogue field
    (``title``/``description``/``remediation``). A field that cannot be recovered keeps the
    words it was recorded with."""
    return {
        field: retranslate(t, finding_id, field, recorded) or recorded
        for field, recorded in fields.items()
    }
