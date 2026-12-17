"""Answering "what is this?" about anything the tool can name, without scanning anything.

Everything needed to teach SPF, DKIM, DMARC, DANE or MTA-STS to somebody who has never
met them is already inside this package: the policy says what it thinks of every TLS
version, cipher suite, group and signature; the catalogue in :mod:`messages` holds the
title, the explanation and the fix of every finding; ``data/algorithms.json`` holds the
vulnerabilities; ``data/profiles/`` holds the published standards and what each one
demands; and ``data/citations.json`` holds the verbatim sentence of the standard behind
each encoded rule. Until now all of it only surfaced when a scan happened to raise it.

This module turns an identifier into that material. It resolves the identifier against
**every** namespace the tool names -- a protocol version, a cipher-suite shape tag, a
cipher suite, a key-exchange group, a signature algorithm, a finding (the mail layer's
``SPF-NEUTRAL`` and ``DMARC-NONE`` included), a vulnerability or a conformance profile --
and answers with one explanation per match, because an identifier that means two things
(``RC4`` is both a shape tag and a vulnerability) must not silently answer for one of them.

No network, no scan, no state: it reads the policy, the profiles and the catalogue, and
composes four sections -- what it is, how it is judged and why, who says so, and the
quotation. The words are the reader's language throughout; the quotations are the
standard's own words and are marked as quotations, never translated.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from string import Formatter
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from .compliance import Profile, group_size, place_text
from .i18n import Translator
from .messages import MESSAGES
from .models import Category, Severity
from .plugins import Plugin, load_plugins
from .plugins.runner import plugin_text
from .policy import Classification, Policy
from .remediation import CATALOGUE_SEVERITY
from .reporting.common import category_label, severity_label
from .tls import accepted
from .tls.constants import (
    NAMED_GROUPS,
    SIGNATURE_SCHEMES,
    TLS13_CIPHER_SUITES,
)
from .vulnerabilities import ACTIVE_PROBE_VULNERABILITIES

#: The namespaces an identifier can land in. The value is the tail of the catalogue key
#: naming the class to the reader (``exp.kind.<kind>``) and the ``kind`` a machine format
#: reports, so it is an identifier and is never translated.
KIND_PROTOCOL = "protocol"
KIND_CIPHER_TAG = "cipher_tag"
KIND_CIPHER_SUITE = "cipher_suite"
KIND_GROUP = "group"
KIND_SIGNATURE = "signature"
KIND_FINDING = "finding"
KIND_VULNERABILITY = "vulnerability"
KIND_PROFILE = "profile"


@dataclass
class Quote:
    """One standard's own words behind one encoded rule, with its attribution."""

    profile: str
    """The standard as the reader should see it named, edition included."""
    rule: str
    """The encoded rule the quotation justifies, as the citation map spells it."""
    location: str
    """Where in the document it is: a section, a table, a recommendation box."""
    text: str
    """The verbatim sentence. Somebody else's words: quoted, never translated."""
    reading: bool = False
    """Whether ``text`` is the encoder's reading of the document rather than its words alone:
    the reading is said in the reader's language with only the document's words quoted inside
    it, so it is not put between quotation marks as a whole (rule 54)."""


@dataclass
class Explanation:
    """What the tool knows about one identifier, in the reader's language."""

    identifier: str
    """The identifier as the tool spells it, which may differ in case from what was asked."""
    kind: str
    """Which namespace it was found in (one of the ``KIND_*`` constants)."""
    name: str
    """Its human name: the finding's title, the vulnerability's name, the standard's name."""
    what: List[str] = field(default_factory=list)
    judged: List[str] = field(default_factory=list)
    who_says: List[str] = field(default_factory=list)
    quotes: List[Quote] = field(default_factory=list)


# --------------------------------------------------------------------------- #
# The shipped citation index
# --------------------------------------------------------------------------- #


def citations_path() -> Path:
    return Path(__file__).resolve().parent / "data" / "citations.json"


def load_citations(path: Optional[Path] = None) -> Dict[str, List[Dict[str, Any]]]:
    """The quoted rules of every standard, keyed ``id@edition``.

    Generated from ``docs/estandares/CITATION_MAP.md`` by ``tools/citations.py`` -- the map
    itself is development material and does not ship, the documents it quotes even less so.
    Defensive like the policy's language overlay: a missing, unreadable or malformed file
    costs the quotations and nothing else, because an explanation without its citation is
    still an explanation, while a crash here would take the whole answer away.
    """
    location = path or citations_path()
    try:
        with location.open(encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return {}
    profiles = data.get("profiles") if isinstance(data, dict) else None
    if not isinstance(profiles, dict):
        return {}
    return {
        key: [row for row in rows if isinstance(row, dict)]
        for key, rows in profiles.items()
        if isinstance(rows, list)
    }


# --------------------------------------------------------------------------- #
# The catalogue's own words
# --------------------------------------------------------------------------- #


def _slots(key: str) -> Dict[str, str]:
    """Every placeholder of a catalogue entry, standing for itself.

    A catalogue sentence is written to be filled with what a scan saw -- the selector, the
    hosts, the number of days. Explaining the finding with nothing scanned, there is no
    value to put there and inventing one would be a fabricated report line, so each slot is
    shown as the slot it is. The names come from both languages' templates, which a test
    holds identical, so the same call fills either one.
    """
    names: Set[str] = set()
    for template in (MESSAGES.get(key) or {}).values():
        for _literal, name, _spec, _conversion in Formatter().parse(template):
            if name:
                names.add(name)
    return {name: f"<{name}>" for name in names}


def _catalogue(t: Translator, finding_id: str, field_name: str) -> str:
    """One field of a catalogued finding, or ``""`` when the catalogue has none.

    A field whose wording a number governs is catalogued as ``_one``/``_many`` and has no
    plain entry; with nothing counted the plural is the general case, so that is the one
    shown.
    """
    for suffix in ("", "_many", "_one"):
        key = f"fnd.{finding_id}.{field_name}{suffix}"
        if key in MESSAGES:
            return t(key, **_slots(key))
    return ""


def catalogued_findings() -> Tuple[str, ...]:
    """Every finding identifier the message catalogue has words for, sorted."""
    return tuple(sorted({
        key.split(".")[1] for key in MESSAGES
        if key.startswith("fnd.") and key.count(".") >= 2
    }))


#: The catalogued identifiers the tool reports as a vulnerability rather than a finding:
#: the active probes and the renegotiation/injection checks, which build a
#: ``VulnerabilityMatch`` from the same catalogue entries every finding is built from.
#: The rest of the vulnerabilities are data and are read from the policy.
_PROBE_VULNERABILITIES = frozenset(ACTIVE_PROBE_VULNERABILITIES)


# --------------------------------------------------------------------------- #
# What a conformance profile demands of the mail layer
# --------------------------------------------------------------------------- #

#: Which mail-authentication requirement of a profile each domain-level finding answers to.
#: This is what lets ``--explain SPF-NEUTRAL`` say which standards care, and which sentence
#: of which document says so: the finding is ours, the requirement is theirs, and this is
#: the join between the two.
_FINDING_REQUIREMENTS: Dict[str, Tuple[str, ...]] = {
    "SPF-MISSING": ("require_spf", "require_spf_reject"),
    "SPF-MULTIPLE": ("require_spf",),
    "SPF-LOOKUPS": ("require_spf",),
    "SPF-INCLUDE-BROKEN": ("require_spf",),
    "SPF-PERMERROR": ("require_spf",),
    "SPF-PTR": ("require_spf",),
    # A record that passes, stays neutral on or softly fails every sender authorises nobody
    # in particular, so it answers to the requirement to deploy SPF at all as much as to the
    # stricter one that names the qualifier.
    "SPF-PASS-ALL": ("require_spf", "require_spf_reject"),
    "SPF-NEUTRAL": ("require_spf", "require_spf_reject"),
    "SPF-SOFTFAIL": ("require_spf", "require_spf_reject"),
    "DKIM-NONE": ("require_dkim",),
    "DKIM-INVALID": ("require_dkim",),
    "DKIM-REVOKED": ("require_dkim",),
    "DKIM-WEAK": ("require_dkim",),
    "DKIM-WEAK-HASH": ("require_dkim",),
    "DKIM-TESTING": ("require_dkim",),
    "DMARC-MISSING": ("require_dmarc", "min_dmarc_policy"),
    "DMARC-INVALID": ("require_dmarc", "min_dmarc_policy"),
    "DMARC-MULTIPLE": ("require_dmarc",),
    "DMARC-NONE": ("require_dmarc", "min_dmarc_policy"),
    "DMARC-PARTIAL": ("require_dmarc", "min_dmarc_policy"),
    "DMARC-SUBDOMAIN-UNPROTECTED": ("require_dmarc", "min_dmarc_policy"),
    "DANE-MISMATCH": ("require_dane", "require_tls_signaling"),
    "DANE-NOT-DNSSEC": ("require_dane", "require_tls_signaling", "require_dnssec"),
    "DANE-TLS-UNAVAILABLE": ("require_dane", "require_starttls"),
    "MTASTS-MISSING": ("require_mta_sts", "require_tls_signaling"),
    "MTASTS-MULTIPLE": ("require_mta_sts", "require_tls_signaling"),
    "MTASTS-UNREACHABLE": ("require_mta_sts", "require_tls_signaling"),
    "MTASTS-INVALID": ("require_mta_sts", "require_tls_signaling"),
    "MTASTS-NOT-ENFORCE": ("require_mta_sts", "require_tls_signaling"),
    "MTASTS-SHORT-MAXAGE": ("require_mta_sts",),
    "MTASTS-MX-MISMATCH": ("require_mta_sts",),
    "MTASTS-POLICY-CERT-INVALID": ("require_mta_sts", "require_tls_signaling"),
    "TLSRPT-MISSING": ("require_tls_rpt",),
    "TLSRPT-MULTIPLE": ("require_tls_rpt",),
    "TLSRPT-NO-RUA": ("require_tls_rpt",),
    "TLSRPT-RUA-INVALID": ("require_tls_rpt",),
    "DNSSEC-UNSIGNED": ("require_dnssec",),
    "DNSSEC-BROKEN": ("require_dnssec",),
    "NO-STARTTLS": ("require_starttls",),
    "STARTTLS-BROKEN": ("require_starttls",),
}

#: How a profile spells each requirement, and how to read its value: ``True`` for the flags,
#: a policy name for ``min_dmarc_policy``.
_REQUIREMENT_FIELDS: Tuple[str, ...] = (
    "require_spf", "require_spf_reject", "require_dkim", "require_dmarc", "min_dmarc_policy",
    "require_dane", "require_mta_sts", "require_tls_rpt", "require_starttls",
    "require_tls_signaling", "require_dnssec",
)


def _requires(profile: Profile, requirement: str) -> bool:
    """Whether this profile actually makes that requirement."""
    return bool(getattr(profile, requirement, False))


# --------------------------------------------------------------------------- #
# Finding the citations of one subject
# --------------------------------------------------------------------------- #


def _rows_for(
    rows: Sequence[Dict[str, Any]], fields: Sequence[str], subject: str, namespace: Set[str],
) -> List[Dict[str, Any]]:
    """The citation rows of one edition that speak about ``subject``.

    An **allowlist** rule speaks about every member of its namespace: naming what is
    permitted is also naming what is not, so a row whose field ends in ``.allow`` applies
    to the subject whether or not it is listed. A **denylist** rule only speaks about what
    it names, so such a row applies when the subject is among the identifiers it names --
    and, when it names none the tool recognises, it is taken as speaking about the class as
    a whole rather than dropped. A requirement (``require_*``) names itself and nothing else.
    """
    found: List[Dict[str, Any]] = []
    for row in rows:
        matched = set(row.get("fields") or ()) & set(fields)
        if not matched:
            continue
        if not any(name.endswith(".allow") for name in matched):
            terms = {str(term) for term in row.get("terms") or ()}
            named = terms & namespace
            if named and subject.lower() not in named:
                continue
        found.append(row)
    return found


def _quotes(
    citations: Dict[str, List[Dict[str, Any]]], profiles: Sequence[Profile],
    fields: Sequence[str], subject: str, namespace: Set[str], t: Translator,
) -> List[Quote]:
    """Every quotation behind ``subject``, one per citing rule, in profile order."""
    quotes: List[Quote] = []
    for profile in profiles:
        rows = citations.get(f"{profile.id}@{profile.edition_id}")
        if not rows:
            continue
        for row in _rows_for(rows, fields, subject, namespace):
            quotes.append(_quote(profile, row, t))
    return quotes


def _quote(profile: Profile, row: Dict[str, Any], t: Translator) -> Quote:
    """One row of the citation map as the reader sees it: attribution and words."""
    text, reading = quoted(str(row.get("quote", "")), t)
    return Quote(profile=profile_label(profile, t), rule=cited(str(row.get("rule", "")), t),
                 location=cited(str(row.get("location", "")), t), text=text, reading=reading)


#: The citation map's cells that are prose, by their English text: the key that says each in
#: the reader's language.
_CITED = {str(entry["en"]): key for key, entry in MESSAGES.items() if key.startswith("exp.cite.")}


def cited(cell: str, t: Translator) -> str:
    """A rule or location cell of the citation map in the reader's language: the prose ones
    are catalogued; in the rest, the places the tool names («Table 1», «Appendix G») are said
    in the reader's language (rule 55), and field names and the document's own section names
    stay as written."""
    key = _CITED.get(cell)
    return t(key) if key else place_text(cell, t)


#: The citation map's quoted-source cells that are the encoder's reading of the document (a
#: table summarised, a caveat, the document's words with a note beside them), by their
#: English text: the key that says each in the reader's language.
_READINGS = {str(entry["en"]): key for key, entry in MESSAGES.items()
             if key.startswith("exp.reading.")}


def quoted(cell: str, t: Translator) -> Tuple[str, bool]:
    """A quoted-source cell of the citation map, and whether it is a reading: a reading in the
    reader's language, with the document's words quoted inside it (rule 54); the document's
    words alone as they were written, never translated."""
    key = _READINGS.get(cell)
    return (t(key), True) if key else (cell, False)


def profile_label(profile: Profile, t: Translator) -> str:
    """A standard named the way a reader can go and find it: its name, and who publishes
    it and in which edition when the profile says so."""
    detail = ", ".join(part for part in (profile.authority_for(t.language),
                                         profile.edition_for(t.language)) if part)
    if detail:
        return t("exp.profile.labelled", name=profile.name, detail=detail)
    return profile.name


# --------------------------------------------------------------------------- #
# Who says what about one subject
# --------------------------------------------------------------------------- #


def _says(t: Translator, profile: Profile, relation_key: str, **kwargs: object) -> str:
    return t("exp.says.line", profile=profile_label(profile, t), relation=t(relation_key, **kwargs))


def _who_says_algorithm(
    profiles: Sequence[Profile], kind: str, subject: str, tags: Sequence[str], t: Translator,
) -> List[str]:
    """Which standards permit, forbid or simply do not list one algorithm.

    An allowlist that does not carry the subject is a refusal, and a silent one: the
    document never names it, so it says "not among the permitted", which is a different
    (and weaker) statement from "forbidden" and is reported as such.
    """
    lines: List[str] = []
    for profile in profiles:
        allow, deny = _lists_for(profile, kind)
        if kind == KIND_CIPHER_SUITE:
            offending = sorted(set(tags) & set(profile.disallowed_cipher_tags))
            if offending:
                lines.append(_says(t, profile, "exp.rel.forbids_tags",
                                   tags=", ".join(offending)))
                continue
        elif kind == KIND_CIPHER_TAG:
            if subject in profile.disallowed_cipher_tags:
                lines.append(_says(t, profile, "exp.rel.forbids"))
            continue
        if allow is not None:
            key = "exp.rel.permits" if subject in allow else "exp.rel.not_permitted"
            lines.append(_says(t, profile, key))
        elif subject in deny:
            lines.append(_says(t, profile, "exp.rel.forbids"))
        elif kind == KIND_GROUP:
            size, bits = group_size(subject)
            minimum = {"ec": profile.min_group_ec_bits,
                       "dh": profile.min_group_dh_bits}.get(size or "")
            if minimum and bits is not None and bits < minimum:
                lines.append(_says(t, profile, "exp.rel.below_bits", bits=minimum))
    return lines


def _lists_for(profile: Profile, kind: str) -> Tuple[Optional[List[str]], List[str]]:
    """The profile's allowlist (or ``None``) and denylist for one class of algorithm."""
    if kind == KIND_PROTOCOL:
        return profile.allowed_protocols, profile.disallowed_protocols
    if kind == KIND_GROUP:
        return profile.allowed_groups, profile.disallowed_groups
    if kind == KIND_SIGNATURE:
        return (profile.allowed_signature_algorithms,
                profile.disallowed_signature_algorithms)
    if kind == KIND_CIPHER_SUITE:
        return profile.allowed_cipher_suites, []
    return None, []


def _who_says_finding(
    profiles: Sequence[Profile], requirements: Sequence[str], t: Translator,
) -> List[str]:
    """Which standards demand the thing this finding says is missing or weak."""
    lines: List[str] = []
    for profile in profiles:
        demanded = [name for name in requirements if _requires(profile, name)]
        if demanded:
            lines.append(_says(t, profile, "exp.rel.requires", rules=", ".join(demanded)))
    return lines


# --------------------------------------------------------------------------- #
# One explanation per namespace
# --------------------------------------------------------------------------- #


def _judged_category(t: Translator, policy: Policy, category: Category) -> str:
    score = policy.category_score(category)
    if score is None:
        return t("exp.judged.category_unscored", category=category_label(t, category))
    return t("exp.judged.category", category=category_label(t, category), score=score)


def _algorithm_explanation(
    identifier: str, kind: str, policy: Policy, profiles: Sequence[Profile],
    citations: Dict[str, List[Dict[str, Any]]], namespace: Set[str], t: Translator,
) -> Explanation:
    """A TLS version, shape tag, cipher suite, group or signature algorithm."""
    classification = _classify(policy, kind, identifier)
    explanation = Explanation(identifier=identifier, kind=kind, name=identifier)
    explanation.what = [t(f"exp.what.{kind}", id=identifier)]
    tags = classification.tags
    if kind == KIND_CIPHER_SUITE:
        explanation.what.append(t("exp.what.suite_tags", tags=", ".join(tags)))
    if kind == KIND_GROUP:
        bits = next((group.bits for group in NAMED_GROUPS if group.name == identifier), None)
        if bits is not None:
            explanation.what.append(t("exp.what.group_bits", bits=bits))
    explanation.judged = [_judged_category(t, policy, classification.category)]
    if classification.note:
        explanation.judged.append(t("exp.judged.note", note=classification.note))
    explanation.who_says = _who_says_algorithm(profiles, kind, identifier, tags, t)
    explanation.quotes = _quotes(
        citations, profiles, _CITATION_FIELDS[kind], identifier, namespace, t)
    if kind == KIND_CIPHER_SUITE:
        for tag in tags:
            explanation.quotes.extend(_quotes(
                citations, profiles, ("cipher_tags.disallow",), tag,
                set(policy.cipher_tags()), t))
        explanation.quotes = _unique(explanation.quotes)
    return explanation


def _classify(policy: Policy, kind: str, identifier: str) -> Classification:
    if kind == KIND_PROTOCOL:
        return policy.classify_protocol(identifier)
    if kind == KIND_GROUP:
        return policy.classify_group(identifier)
    if kind == KIND_SIGNATURE:
        return policy.classify_signature(identifier)
    if kind == KIND_CIPHER_SUITE:
        return policy.classify_cipher(identifier)
    return policy.classify_cipher_tag(identifier)


#: Which encoded-rule fields of the citation map speak about each class of subject.
_CITATION_FIELDS: Dict[str, Tuple[str, ...]] = {
    KIND_PROTOCOL: ("protocols.allow", "protocols.disallow"),
    KIND_CIPHER_TAG: ("cipher_tags.disallow",),
    KIND_CIPHER_SUITE: ("cipher_suites.allow",),
    KIND_GROUP: ("groups.allow", "groups.disallow"),
    KIND_SIGNATURE: ("signature_algorithms.allow", "signature_algorithms.disallow"),
}


def _finding_explanation(
    identifier: str, profiles: Sequence[Profile],
    citations: Dict[str, List[Dict[str, Any]]], t: Translator,
) -> Explanation:
    """A finding (or one of the probe-raised vulnerabilities catalogued beside them)."""
    kind = KIND_VULNERABILITY if identifier in _PROBE_VULNERABILITIES else KIND_FINDING
    title = _catalogue(t, identifier, "title")
    explanation = Explanation(identifier=identifier, kind=kind, name=title or identifier)
    explanation.what = [t(f"exp.what.{kind}", id=identifier, name=title or identifier)]
    explanation.judged.append(t(
        "exp.judged.severity", severity=severity_label(t, CATALOGUE_SEVERITY[identifier])))
    # The explanation and the fix, in that order: the same two fields a report shows when a
    # scan raises this, and the whole reason asking about it without scanning is worth it.
    for catalogue_field, template in (("description", ""), ("remediation", "exp.judged.fix")):
        text = _catalogue(t, identifier, catalogue_field)
        if not text:
            continue
        explanation.judged.append(t(template, fix=text) if template else text)
    requirements = _FINDING_REQUIREMENTS.get(identifier, ())
    explanation.who_says = _who_says_finding(profiles, requirements, t)
    explanation.quotes = _quotes(
        citations, profiles, requirements, identifier, set(), t)
    return explanation


def _vulnerability_explanation(
    entry: Dict[str, Any], policy: Policy, profiles: Sequence[Profile],
    citations: Dict[str, List[Dict[str, Any]]], t: Translator,
) -> Explanation:
    """A vulnerability of the policy: what it is, how bad, how to close it, who forbids
    the thing that produces it."""
    identifier = str(entry.get("id", ""))
    name = str(entry.get("name") or identifier)
    explanation = Explanation(
        identifier=identifier, kind=KIND_VULNERABILITY, name=name)
    explanation.what = [t("exp.what.vulnerability", id=identifier, name=name)]
    explanation.judged = [
        t("exp.judged.severity", severity=severity_label(t, Severity(entry["severity"])))]
    if entry.get("description"):
        explanation.judged.append(str(entry["description"]))
    if entry.get("remediation"):
        explanation.judged.append(t("exp.judged.fix", fix=str(entry["remediation"])))
    references = [str(ref) for ref in entry.get("references") or ()]
    if references:
        explanation.judged.append(t("exp.judged.references", references=", ".join(references)))

    protocols, tags = _detects(entry.get("detection") or {})
    for protocol in sorted(protocols):
        explanation.who_says.extend(
            _who_says_algorithm(profiles, KIND_PROTOCOL, protocol, (), t))
        explanation.quotes.extend(_quotes(
            citations, profiles, _CITATION_FIELDS[KIND_PROTOCOL], protocol,
            set(policy.protocol_ids()), t))
    for tag in sorted(tags):
        explanation.who_says.extend(
            _who_says_algorithm(profiles, KIND_CIPHER_TAG, tag, (), t))
        explanation.quotes.extend(_quotes(
            citations, profiles, _CITATION_FIELDS[KIND_CIPHER_TAG], tag,
            set(policy.cipher_tags()), t))
    if protocols or tags:
        explanation.what.append(t(
            "exp.what.detected_by",
            evidence=", ".join(sorted(protocols) + sorted(tags))))
    # A detection that names two things a standard judges the same way would say it twice.
    explanation.who_says = list(dict.fromkeys(explanation.who_says))
    explanation.quotes = _unique(explanation.quotes)
    return explanation


def _unique(quotes: Sequence[Quote]) -> List[Quote]:
    """The quotations with the repeats dropped, first occurrence kept: a subject reached
    through two doors (a suite by name and by shape tag) must not be cited twice."""
    seen: Set[Tuple[str, str, str]] = set()
    unique: List[Quote] = []
    for quote in quotes:
        key = (quote.profile, quote.rule, quote.text)
        if key not in seen:
            seen.add(key)
            unique.append(quote)
    return unique


def _detects(condition: Dict[str, Any]) -> Tuple[Set[str], Set[str]]:
    """The protocol versions and cipher-suite shape tags a detection tree looks for."""
    protocols: Set[str] = set()
    tags: Set[str] = set()
    if "protocol" in condition:
        protocols.add(str(condition["protocol"]))
    elif "cipher_tag" in condition:
        tags.add(str(condition["cipher_tag"]))
    elif "not" in condition:
        sub_protocols, sub_tags = _detects(condition["not"])
        protocols |= sub_protocols
        tags |= sub_tags
    else:
        for sub in condition.get("all") or condition.get("any") or ():
            sub_protocols, sub_tags = _detects(sub)
            protocols |= sub_protocols
            tags |= sub_tags
    return protocols, tags


def _profile_explanation(
    profile: Profile, citations: Dict[str, List[Dict[str, Any]]], t: Translator,
) -> Explanation:
    """A conformance profile: which document it is, what it demands, and its own words."""
    explanation = Explanation(
        identifier=f"{profile.id}@{profile.edition_id}" if profile.edition_id else profile.id,
        kind=KIND_PROFILE, name=profile.name)
    explanation.what = [t("exp.what.profile", id=profile.id, name=profile_label(profile, t))]
    if profile.reference:
        explanation.what.append(t("exp.what.profile_reference",
                                  reference=profile.reference_for(t.language)))
    if profile.url:
        explanation.what.append(t("exp.what.profile_url", url=profile.url))
    # The profile file's summary is marked as the quotation it is. Its ``notes`` are the
    # encoder's working notes (in English, naming internal modules): not shown to a reader.
    if profile.summary:
        explanation.what.append(t("exp.quote.text", text=profile.summary_for(t.language)))
    explanation.judged = [t(f"exp.judged.profile_kind.{profile.kind}")]
    explanation.judged.extend(_profile_rules(profile, t))
    explanation.who_says = [_says(t, profile, "exp.rel.is_the_standard")]
    rows = citations.get(f"{profile.id}@{profile.edition_id}") or []
    explanation.quotes = [_quote(profile, row, t) for row in rows]
    return explanation


def _profile_rules(profile: Profile, t: Translator) -> List[str]:
    """Every rule this profile encodes, as ``field: value`` -- the same field names the
    citation map keys its quotations by, so the two sections read as one."""
    rules: List[Tuple[str, str]] = []
    for label, names in (
        ("protocols.allow", profile.allowed_protocols),
        ("protocols.disallow", profile.disallowed_protocols),
        ("cipher_suites.allow", profile.allowed_cipher_suites),
        ("cipher_tags.disallow", profile.disallowed_cipher_tags),
        ("groups.allow", profile.allowed_groups),
        ("groups.disallow", profile.disallowed_groups),
        ("signature_algorithms.allow", profile.allowed_signature_algorithms),
        ("signature_algorithms.disallow", profile.disallowed_signature_algorithms),
        ("certificate.allow_key_types", profile.allowed_certificate_keys),
        ("certificate.allow_signatures", profile.allowed_certificate_signatures),
    ):
        if names:
            rules.append((label, ", ".join(names)))
    if profile.forbidden_local_categories:
        # the policy's categories, in words, as --show-policy says them
        rules.append(("forbid_local_categories", ", ".join(
            t(f"rep.cat.{name}") if f"rep.cat.{name}" in MESSAGES else name
            for name in profile.forbidden_local_categories)))
    for label, number in (
        ("certificate.min_rsa_bits", profile.min_rsa_bits),
        ("certificate.min_ec_bits", profile.min_ec_bits),
        ("minimum_security_strength", profile.min_security_strength),
        ("groups.min_ec_bits", profile.min_group_ec_bits),
        ("groups.min_dh_bits", profile.min_group_dh_bits),
    ):
        if number:
            rules.append((label, str(number)))
    if profile.disallow_sha1_certificate:
        rules.append(("certificate.disallow_sha1", "true"))
    if profile.require_ocsp_stapling:
        rules.append(("ocsp_stapling.require", "true"))
    if profile.require_ocsp_stapling_when_ocsp_url:
        rules.append(("ocsp_stapling.require_when_ocsp_url", "true"))
    if profile.required_tls_features:
        rules.append(("tls_features.require", ", ".join(profile.required_tls_features)))
    if profile.reject_client_renegotiation:
        rules.append(("renegotiation.reject_client_initiated", "true"))
    for label, flag in (
        ("certificate.require_revocation_info", profile.require_revocation_info),
        ("require_post_quantum", profile.require_post_quantum),
        ("early_data.forbid", profile.forbid_early_data),
    ):
        if flag:
            rules.append((label, "true"))
    for requirement in _REQUIREMENT_FIELDS:
        demanded = getattr(profile, requirement)
        if demanded:
            rules.append((requirement, "true" if demanded is True else str(demanded)))
    return [t("exp.says.rule", rule=rule, value=value) for rule, value in rules]


# --------------------------------------------------------------------------- #
# Resolution
# --------------------------------------------------------------------------- #


def _known_cipher_suites() -> Set[str]:
    return set(TLS13_CIPHER_SUITES.values()) | set(accepted.KNOWN.values())


def _namespaces(policy: Policy) -> Dict[str, Set[str]]:
    """Every identifier the tool names, by namespace -- what an ``--explain`` is resolved
    against, and what tells a citation row's listed identifiers from its prose."""
    return {
        KIND_PROTOCOL: set(policy.protocol_ids()),
        KIND_CIPHER_TAG: set(policy.cipher_tags()),
        KIND_CIPHER_SUITE: _known_cipher_suites(),
        KIND_GROUP: set(policy.group_names()) | {group.name for group in NAMED_GROUPS},
        KIND_SIGNATURE: set(policy.signature_names()) | set(SIGNATURE_SCHEMES.values()),
    }


def _match(identifier: str, names: Set[str]) -> Optional[str]:
    """The name as the tool spells it, matched without regard to case; ``None`` if unknown."""
    if identifier in names:
        return identifier
    folded = identifier.casefold()
    return next((name for name in sorted(names) if name.casefold() == folded), None)


def explain(
    identifier: str, *, policy: Policy, profiles: Sequence[Profile],
    editions: Dict[str, Profile], citations: Dict[str, List[Dict[str, Any]]],
    t: Translator,
) -> List[Explanation]:
    """Everything the tool can say about ``identifier``, one explanation per match.

    Every namespace is consulted and every match is returned: an identifier that names two
    things (``RC4`` is a cipher-suite shape tag *and* a vulnerability, ``DES`` likewise)
    gets both answers, because answering for one of them and staying silent about the other
    is how a reader ends up sure of something that is only half true. An empty list means
    the tool does not know the identifier.
    """
    found: List[Explanation] = []
    namespaces = _namespaces(policy)

    # A bare id means the edition in force and ``id@edition`` means that one, exactly as
    # ``--profile`` resolves them, so the two names of the same document answer once.
    by_key: Dict[str, Profile] = {profile.id: profile for profile in profiles}
    by_key.update(editions)
    profile_key = _match(identifier, set(by_key))
    if profile_key is not None:
        found.append(_profile_explanation(by_key[profile_key], citations, t))

    for kind in (KIND_PROTOCOL, KIND_CIPHER_TAG, KIND_CIPHER_SUITE, KIND_GROUP, KIND_SIGNATURE):
        name = _match(identifier, namespaces[kind])
        if name is not None:
            found.append(_algorithm_explanation(
                name, kind, policy, profiles, citations, namespaces[kind], t))

    for entry in policy.vulnerabilities():
        names = {str(entry.get("id", "")), str(entry.get("name", ""))} - {""}
        if identifier.casefold() in {name.casefold() for name in names}:
            found.append(_vulnerability_explanation(entry, policy, profiles, citations, t))

    catalogue_name = _match(identifier, set(catalogued_findings()))
    if catalogue_name is not None:
        found.append(_finding_explanation(catalogue_name, profiles, citations, t))
    for plugin in builtin_plugins():
        if plugin.id.casefold() == identifier.casefold():
            found.append(_plugin_explanation(plugin, t))
    return found


def builtin_plugins() -> List[Plugin]:
    """The detections that ship with the tool (``plugins/builtin``): what they raise --
    STARTTLS-STRIPPABLE, CLIENT-SIMULATION, shared-certificate... -- is in almost every
    report, so ``--explain`` and ``--list-vulnerabilities`` must know it too."""
    plugins, _problems = load_plugins([], include_builtin=True)
    return list(plugins)


def _plugin_explanation(plugin: Plugin, t: Translator) -> Explanation:
    """A built-in plugin's finding or vulnerability, in the reader's language."""
    kind = KIND_VULNERABILITY if plugin.kind == "vulnerability" else KIND_FINDING
    name = plugin_text(plugin, "name", plugin.name, t)
    explanation = Explanation(identifier=plugin.id, kind=kind, name=name)
    explanation.what = [t(f"exp.what.{kind}", id=plugin.id, name=name),
                        t("exp.what.builtin_plugin")]
    explanation.judged.append(t("exp.judged.severity",
                                severity=severity_label(t, plugin.severity)))
    description = plugin_text(plugin, "description", plugin.description, t)
    if description:
        explanation.judged.append(description)
    remediation = plugin_text(plugin, "remediation", plugin.remediation, t)
    if remediation:
        explanation.judged.append(t("exp.judged.fix", fix=remediation))
    if plugin.references:
        explanation.judged.append(t("exp.judged.references",
                                    references=", ".join(plugin.references)))
    return explanation
