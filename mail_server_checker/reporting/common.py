"""What the human formats share: labels, the prioritised summary, the one-line "what
drives the grade", the readable technical detail of a service and the comment wrapping
of a configuration block.

Text (which the console reuses) and HTML both draw on these builders, so the two reports
say the same things in the same order and translate the same way -- the builders take the
run's translator and never a literal.
"""

from __future__ import annotations

import re
import textwrap
import time
from typing import Dict, List, NamedTuple, Optional, Sequence, Set, Tuple, TypeVar

from ..assessment import config_flavour, unmeasured_reason
from ..compliance import load_profiles
from ..domain_findings import catalogued, known_system_error, reason_text
from ..i18n import Translator
from ..messages import MESSAGES
from ..models import (
    INTERNAL_ERROR,
    INVALID_TARGET,
    PROBE_NOT_TESTED_REASONS,
    TLS_AUTH_UNREAD_REASONS,
    UNTESTED_PROBES,
    Category,
    ClassAssessment,
    ComplianceResult,
    ComplianceStatus,
    DomainPolicies,
    EndpointResult,
    MailScanReport,
    MailTargetResult,
    Recommendation,
    SecurityStrength,
    Severity,
    TlsFeatures,
    Verdict,
    severity_rank,
)
from ..policy_findings import lookup_failed, target_not_scanned, tlsa_owner
from ..software import parse_greeting

#: The notes :func:`pki.certificates.verify_chain_signatures` can leave on a chain, and the
#: key that says each in the reader's language. The note stays English in the data (the JSON
#: contract); the human reports translate it here. An unknown note passes through untouched.
_CHAIN_NOTE_KEYS = {
    "a certificate could not be parsed to verify its signature": "rep.chainnote.unparsable",
    "the presented chain offers no link to verify without its root": "rep.chainnote.no_link",
    "a certificate signature did not verify against its issuer": "rep.chainnote.invalid",
    "a chain signature uses an algorithm not verified here": "rep.chainnote.unverified_algorithm",
    "every presented certificate signature verifies": "rep.chainnote.verifies",
    "an issuer's RSA public exponent (1 or even) makes it no RSA key": "rep.chainnote.no_rsa_key",
}

#: The algorithm classes the grade driver names, and the category phrases it uses.
_CLASS_REASON_KEYS = {
    Category.INSECURE: "rep.cap.class_insecure",
    Category.WEAK: "rep.cap.class_weak",
    Category.ACCEPTABLE: "rep.cap.class_acceptable",
}

#: The grade caps that are about the certificate, not the cipher configuration.
_CERTIFICATE_CAPS = frozenset({"certificate_invalid", "self_signed"})

#: The handshake features, in report order: attribute -> label key.
_FEATURES = (
    ("secure_renegotiation", "rep.feat.secure_renegotiation"),
    ("extended_master_secret", "rep.feat.extended_master_secret"),
    ("encrypt_then_mac", "rep.feat.encrypt_then_mac"),
    ("fallback_scsv", "rep.feat.fallback_scsv"),
    ("downgrade_sentinel", "rep.feat.downgrade_sentinel"),
    ("enforces_cipher_preference", "rep.feat.cipher_preference"),
    ("grease_tolerant", "rep.feat.grease"),
    ("ocsp_stapling", "rep.feat.ocsp_staple"),
    ("early_data", "rep.feat.early_data"),
)


def noun(t: Translator, name: str, n: int) -> str:
    """``name`` ("service", "domain") in the number ``n`` asks for: «1 servicio», «0 de 1
    servicio», «2 servicios» (rule 45)."""
    return t(f"rep.noun.{name}" if n == 1 else f"rep.noun.{name}s")


def severity_label(t: Translator, severity: Severity) -> str:
    return t(f"rep.severity.{severity.value}")


def verdict_label(t: Translator, verdict: Verdict) -> str:
    return t(f"rep.verdict.{verdict.value}")


def category_label(t: Translator, category: Category) -> str:
    return t(f"rep.cat.{category.value}")


def flag_label(t: Translator, value: Optional[bool]) -> str:
    """A tri-state value as a word: yes / no / not determined."""
    if value is None:
        return t("rep.val.unknown")
    return t("rep.val.yes") if value else t("rep.val.no")


def class_name(t: Translator, key: str) -> str:
    """The translated name of an algorithm class (``cipher`` -> "cipher suites")."""
    label = t(f"rep.cls.{key}")
    return key if label == f"rep.cls.{key}" else label


#: Each chain note by a stable id (the JSON's ``signature_note_id``), in kebab-case like the
#: other enumerated values of the JSON (``not-assessed``), and the same id for the same note
#: across the family of tools (R17-03).
CHAIN_NOTE_IDS = {
    "a certificate could not be parsed to verify its signature": "unparsed",
    "the presented chain offers no link to verify without its root": "no-link",
    "a certificate signature did not verify against its issuer": "mismatch",
    "a chain signature uses an algorithm not verified here": "unverified-algorithm",
    "every presented certificate signature verifies": "all-verify",
    "an issuer's RSA public exponent (1 or even) makes it no RSA key": "no-rsa-key",
}
#: The ids a report of the previous version wrote (``verifies``, ``no_link``...): read back.
_LEGACY_CHAIN_NOTE_IDS = {note: key.rsplit(".", 1)[1] for note, key in _CHAIN_NOTE_KEYS.items()}
CHAIN_NOTES_BY_ID = {
    **{ident: note for note, ident in _LEGACY_CHAIN_NOTE_IDS.items()},
    **{ident: note for note, ident in CHAIN_NOTE_IDS.items()},
}


def chain_note_text(t: Translator, note: str) -> str:
    """A chain-signature note in the reader's language (see :data:`_CHAIN_NOTE_KEYS`)."""
    key = _CHAIN_NOTE_KEYS.get(note)
    return t(key) if key else note


def revocation_status(t: Translator, status: str) -> str:
    """An OCSP/CRL status word (``good``, ``revoked``...) translated; ``-`` when not asked."""
    if not status:
        return "-"
    key = f"rep.ocsp.{status}"
    return t(key) if key in MESSAGES else status


def config_software(endpoint: EndpointResult) -> str:
    """The software the service's configuration block is written for (Postfix/Dovecot)."""
    return config_flavour(endpoint)[0]


def wrap_comment(text: str, width: int = 88) -> List[str]:
    """A comment as ``# `` lines: each paragraph of ``text`` wrapped to ``width``."""
    lines: List[str] = []
    for paragraph in text.split("\n"):
        wrapped = textwrap.wrap(paragraph, width=width) or [""]
        lines.extend(f"# {line}".rstrip() for line in wrapped)
    return lines


def has_detail(endpoint: EndpointResult) -> bool:
    """Whether a service has measured facts to show: it answered, and was not cleartext-only."""
    if not endpoint.reachable:
        return False
    return not (endpoint.implicit_tls is False and endpoint.starttls_advertised is False)


def grade_label(endpoint: EndpointResult, t: Translator) -> str:
    """The grade as a report shows it: ``≤A`` for a service scanned only in part, whose grade
    is what the measured part earned -- a ceiling the unmeasured part can only lower."""
    if endpoint.grade and endpoint.incomplete:
        return t("rep.grade.at_most", grade=endpoint.grade)
    return endpoint.grade


def system_error_text(error: str, t: Translator) -> str:
    """A network error in ``t``'s language, the same in every report and on the web (rule
    40): a known one (refused, no answer, no route, the name does not resolve, cut) only as
    its words; any other with the tool's own phrases translated, or else "connection error"
    and the system's text in brackets -- never an error without a word of the language."""
    known = known_system_error(error)
    if known:
        return t(known)
    # the tool's own reasons («the server refused STARTTLS: 454») are not connection errors:
    # said as themselves, never under a prefix that is not theirs (rule 56)
    return reason_text(error, t) if catalogued(error) else t("rsn.sys.other", detail=error)


def nested_error_text(error: str, t: Translator) -> str:
    """The ``error`` of a part of the scan (a protocol version, the certificate, its
    revocation, a DNS policy) in ``t``'s language (rule 56): a network error a reader knows
    by name in its words, the tool's own reasons translated, and any other text -- the
    system's -- in brackets after the word "error"."""
    known = known_system_error(error)
    if known:
        return t(known)
    return reason_text(error, t) if catalogued(error) else t("rsn.other", detail=error)


def service_error_text(endpoint: EndpointResult, t: Translator) -> str:
    """Why a service could not be scanned, in ``t``'s language (:func:`system_error_text`);
    "nothing answered" when it does not say. Every format says it with this."""
    return system_error_text(endpoint.error, t) if endpoint.error else t("inv.no_answer")


def endpoint_heading(endpoint: EndpointResult, t: Translator) -> str:
    """``[grade/verdict] host:port protocol · STARTTLS|implicit TLS`` (plus the state of a
    service that never got as far as TLS)."""
    tag = f"[{grade_label(endpoint, t) or '-'}/{verdict_label(t, endpoint.verdict)}]"
    transport = t("rep.html.implicit_tls") if endpoint.implicit_tls else t("rep.html.starttls")
    head = f"{tag} {endpoint.host}:{endpoint.port} {endpoint.protocol} · {transport}"
    if not endpoint.reachable:
        return f"{head}  {t('cli.report.unreachable')} ({service_error_text(endpoint, t)})"
    if endpoint.implicit_tls is False and endpoint.starttls_advertised is False:
        return f"{head}  {t('cli.report.cleartext')}"
    return head


# --------------------------------------------------------------------------- #
# The prioritised summary
# --------------------------------------------------------------------------- #


class Priority(NamedTuple):
    """One entry of the "fix first" list: where, how bad, and what."""

    target: str
    severity: Severity
    title: str


def _bare(host: str) -> str:
    return host.lower().rstrip(".")


def priority_where(result: MailTargetResult, endpoint: EndpointResult) -> str:
    """Where a "fix first" entry is: ``host:port``, preceded by the target it came from when
    the service was reached through it (an MX or SRV of a domain) -- two domains sharing a
    mail exchanger otherwise read as one service listed twice."""
    service = f"{endpoint.host}:{endpoint.port}"
    if _bare(endpoint.host) == _bare(result.target.host):
        return service
    return f"{result.target.raw} → {service}"


def priorities(report: MailScanReport, minimum: Severity = Severity.HIGH) -> List[Priority]:
    """Every finding and vulnerability across the run at or above ``minimum``, worst first:
    the whole list "Fix first" is cut from (:func:`fix_first`), so a renderer can say how
    many it leaves out."""
    entries: List[Priority] = []
    for result in report.results:
        for finding in result.findings:
            entries.append(Priority(result.target.raw, finding.severity, finding.title))
        for endpoint in result.endpoints:
            where = priority_where(result, endpoint)
            for finding in endpoint.findings:
                entries.append(Priority(where, finding.severity, finding.title))
            for match in endpoint.vulnerabilities:
                if match.counts_against_the_server:  # never a client-side one as "critical"
                    entries.append(Priority(where, match.severity, f"{match.id}: {match.name}"))
    floor = severity_rank(minimum)
    worst = [entry for entry in entries if severity_rank(entry.severity) <= floor]
    worst.sort(key=lambda entry: severity_rank(entry.severity))
    return worst


def anything_to_fix(report: MailScanReport) -> bool:
    """Whether the run found anything at all on what it scanned -- a finding or a
    vulnerability on a target it could scan. Without one (nothing scanned, or nothing found),
    «Fix first» and its kin are left out rather than said empty (rule 44)."""
    return any(not not_scanned(result) and (
        result.findings or any(e.findings or e.vulnerabilities for e in result.endpoints))
        for result in report.results)


def fix_first(report: MailScanReport) -> Tuple[List[Priority], int]:
    """What to fix first: the worst findings across every target (:func:`priorities`), cut
    with the common cap (:func:`capped`), and how many critical or high ones it leaves out."""
    return capped(priorities(report))


def finding_titles(report: MailScanReport) -> Dict[str, str]:
    """Each finding id the report holds, as the title a reader sees on its first instance
    (the run's language): the summary and ``--compare`` count findings by id, which is the
    machine's key; a person reads the title."""
    titles: Dict[str, str] = {}
    for result in report.results:
        for finding in result.findings:
            titles.setdefault(finding.id, finding.title)
        for endpoint in result.endpoints:
            for finding in endpoint.findings:
                titles.setdefault(finding.id, finding.title)
    return titles


#: The message key that names each catalogued finding when it stands for every instance at
#: once: the catalogue title when it has no slot to fill, else the finding's generic name
#: (``rep.fname.<id>``) when its title holds a value that differs between instances (the days,
#: the selector, the host), and a builtin plugin's by the plugin's name.
_FINDING_NAMES: Dict[str, str] = {
    **{key.split(".")[1]: key for key, entry in MESSAGES.items()
       if key.startswith("fnd.") and key.endswith(".title") and "{" not in "".join(entry.values())},
    **{key.split(".", 2)[2]: key for key in MESSAGES if key.startswith("rep.fname.")},
    # a builtin plugin's finding: by the name the catalogue gives the plugin
    **{key.split(".")[1]: key for key in MESSAGES
       if key.startswith("plg.") and key.endswith(".name")},
}


def finding_name(t: Translator, finding_id: str, titles: Dict[str, str]) -> str:
    """A finding named for a person, in ``t``'s language, when it stands for every instance
    of it at once (a count, a change against a baseline): its catalogued name
    (:data:`_FINDING_NAMES`), else the title one instance carries (``titles``, see
    :func:`finding_titles`: a plugin's own finding), else the id."""
    key = _FINDING_NAMES.get(finding_id)
    return t(key) if key else (titles.get(finding_id) or finding_id)


def most_frequent(
    report: MailScanReport, t: Translator,
) -> Tuple[List[Tuple[str, str]], int]:
    """``(finding title, "N of M services|domains")``, most widespread first, cut with the
    common cap (:func:`capped`), and how many findings it leaves out. The title is the one
    :func:`finding_name` gives, the same in every human format.

    A finding raised on services is counted against the services scanned, and one raised on
    domains against the domains; adding the two (as this once did) gave a total that was
    neither -- "1 of 2" for a single ``host:port``.
    """
    services = report.summary.services_scanned
    domains = sum(1 for result in report.results if result.target.discover_mx)
    on_services = {finding.id for result in report.results for endpoint in result.endpoints
                   for finding in endpoint.findings}
    rows: List[Tuple[str, str]] = []
    titles = finding_titles(report)
    widest, remaining = capped(list(report.summary.by_finding.items()))
    for finding_id, count in widest:
        name = finding_name(t, finding_id, titles)
        if finding_id in on_services:
            rows.append((name, t("rep.html.count_of_services", count=count,
                                 total=services, noun=noun(t, "service", services))))
        else:
            rows.append((name, t("rep.html.count_of_domains", count=count,
                                 total=domains, noun=noun(t, "domain", domains))))
    return rows, remaining


# --------------------------------------------------------------------------- #
# The fleet remediation plan
# --------------------------------------------------------------------------- #

#: What a plan entry is, which decides both how it is labelled and where it is applied:
#: a directive in a server's configuration, a record in a domain's zone, or work that is
#: neither (renew a certificate, upgrade the software). The value is the message key suffix
#: (``rep.plan.kind_*``), so the renderers never spell the words themselves.
PLAN_CONFIG = "config"
PLAN_DNS = "dns"
PLAN_ACTION = "action"


# --------------------------------------------------------------------------- #
# The reanalysis banner, and what a reanalysis could not judge
# --------------------------------------------------------------------------- #


class UnjudgedGroup(NamedTuple):
    """One check a reanalysis could not remake, and everywhere it was lost."""

    check: str
    reason: str
    scopes: Tuple[str, ...]
    """The domains and services it was lost on, in report order; empty for a check lost
    across the run as a whole (the plugins that were not run)."""


def unjudged_groups(report: MailScanReport) -> List[UnjudgedGroup]:
    """The declarations of :attr:`ReanalysisProvenance.unjudged`, grouped by check.

    One line per check with the places behind it, not one line per place: a reanalysis of
    sixty domains declares the same handful of checks sixty times, and a caveat repeated
    three hundred times is a caveat nobody reads. The grouping is done once, here, so the
    console, the text file and the HTML say exactly the same thing.
    """
    provenance = report.reanalysed_from
    if provenance is None:
        return []
    order: List[str] = []
    reasons: Dict[str, str] = {}
    scopes: Dict[str, List[str]] = {}
    for entry in provenance.unjudged:
        if entry.check not in reasons:
            order.append(entry.check)
            reasons[entry.check] = entry.reason
            scopes[entry.check] = []
        if entry.scope and entry.scope not in scopes[entry.check]:
            scopes[entry.check].append(entry.scope)
    return [
        UnjudgedGroup(check=check, reason=reasons[check], scopes=tuple(scopes[check]))
        for check in order
    ]


def check_name(check: str, t: Translator) -> str:
    """A reanalysis check by its name in the reader's language, never by its id (the id
    stays in JSON and SARIF). A field with no check of its own is named by the field."""
    key = f"rep.re.check.{check}"
    name = t(key)
    return t("rep.re.check_other", field=check) if name == key else name


def upper_first(text: str) -> str:
    """The first letter raised, for a name that starts a sentence (``sondas activas`` at
    the head of a line); the catalogue keeps it lowered for the middle of one."""
    return text[:1].upper() + text[1:]


#: Lower-case names a line may open with that stay as they are: the protocols, written as the
#: tool writes them everywhere.
_LOWER_NAMES = frozenset({"smtp", "smtps", "submission", "submissions", "imap", "imaps",
                          "pop", "pops", "managesieve", "sieve", "localhost"})

#: The first word of a text, when it is one: letters only, ended by a space, a colon or the
#: end -- never part of an identifier (``x25519``, ``rsa_pkcs1_sha1``, ``mx.example``).
_OPENING_WORD = re.compile(r"([^\W\d_]+)(?=[\s:,;)]|$)")


def sentence_case(text: str) -> str:
    """``text`` as the opening of a sentence: its first word raised when it is a word -- a
    measured value, an evidence phrase, a status (``sin DANE/TLSA``, ``ninguno``) -- and left
    as it is when it is a name or an identifier (``x25519``, ``smtp``, ``mailServerChecker``,
    ``mx1.example.com``)."""
    match = _OPENING_WORD.match(text)
    if match is None:
        return text
    word = match.group(1)
    if word in _LOWER_NAMES or any(letter.isupper() for letter in word[1:]):
        return text
    return upper_first(text)


def unjudged_line(group: UnjudgedGroup, t: Translator) -> str:
    """One declaration as a sentence: the check, why, and where -- named with the common cap
    (:func:`named`), like everywhere else a list of places is shown. The check opens the
    sentence, so it takes a capital."""
    check = upper_first(check_name(group.check, t))
    if not group.scopes:
        return t("rep.re.unjudged_run", check=check, reason=group.reason)
    return t("rep.re.unjudged_item", check=check, reason=group.reason,
             scopes=named(group.scopes, t))


def unjudged_intro(report: MailScanReport, t: Translator) -> str:
    """The sentence above the declarations, in the number the run actually has: one stored
    report or several. Two strings rather than one with a parenthesised plural in it."""
    provenance = report.reanalysed_from
    several = provenance is not None and len(provenance.sources) > 1
    return t(f"rep.re.unjudged_intro_{'many' if several else 'one'}")


def reanalysis_sources(report: MailScanReport, t: Translator) -> Tuple[List[str], int]:
    """The stored reports a reanalysis was built from, one line each naming the file and
    **the date its observations were taken** -- the date the report is really about -- cut
    with the common cap (:func:`capped`), and how many it leaves out (the JSON keeps them
    all). A source that recorded no date says so; guessing one would be the very lie the
    banner is there to prevent."""
    provenance = report.reanalysed_from
    sources, remaining = capped(provenance.sources if provenance is not None else [])
    return [
        t("rep.re.source", path=source.path,
          scanned_at=source.scanned_at or t("rep.re.scanned_at_unknown"),
          schema=source.schema_version)
        for source in sources
    ], remaining



class PlanEntry(NamedTuple):
    """One change of the remediation plan: what to apply, what it closes, and where."""

    kind: str
    """:data:`PLAN_CONFIG`, :data:`PLAN_DNS` or :data:`PLAN_ACTION`."""
    change: str
    """The line to paste (a directive, or a DNS record), or the prose when there is none."""
    comment: str
    """What the change does and what it stops accepting. Never dropped from an entry that
    has a line to paste -- that caveat is the whole difference between a plan and a pile of
    lines somebody pastes blind. Empty only when the change IS that prose (there is nothing
    to paste), because then the entry would print the same sentence twice."""
    caveat_target: str
    """Which place :attr:`comment` was written for -- the first one that had a comment.
    Empty when there is no comment at all."""
    caveat_varies: bool
    """Whether the places this change applies to were given *different* comments.

    One entry carries one comment, and a comment names what stops being accepted; each
    server names what IT offers, so the same directive is explained differently on a server
    that still has TLS 1.0 and on one that only has TLS 1.1. Applying the line fleet-wide on
    the strength of the one sentence shown retires, somewhere down the list, something that
    sentence never mentioned -- so when they differ the entry says whose sentence it is
    showing. When they all agree it says nothing: a warning printed every time is a warning
    nobody reads."""
    severity: Severity
    """The worst severity the change closes: what puts the entry where it is in the list."""
    closes: int
    """How many findings (and vulnerabilities) it closes, counted once per place."""
    by_severity: Dict[str, int]
    """How many of each severity it closes, worst first -- what the JSON report carries."""
    scopes: Tuple[str, ...]
    """Where it applies: the services for a directive, the domains for a DNS record."""


class _Issue(NamedTuple):
    """A finding or a vulnerability as the plan sees it: where it is, what it is, how bad,
    and what its own text says to do about it."""

    scope: str
    id: str
    severity: Severity
    remediation: str


class _Group:
    """The places one change applies, and everything it closes across all of them."""

    def __init__(self, kind: str, change: str) -> None:
        self.kind = kind
        self.change = change
        self.scopes: List[str] = []
        self.comments: Dict[str, str] = {}
        self.severities: List[Severity] = []
        self.counted: Set[Tuple[str, str]] = set()

    def add(self, scope: str, comment: str, issues: Sequence[_Issue]) -> None:
        """One place, the comment that place's own block gave this change, and the issues it
        closes there. A place is listed once and a finding is counted once, however many
        suggested lines happen to be the same text: the headline of an entry is how much
        work it closes, and a number that counts the same finding twice is worse than no
        number. The comment is kept per place, because that is the only way to know whether
        the one the entry shows speaks for the rest (see :attr:`PlanEntry.caveat_varies`)."""
        if scope not in self.scopes:
            self.scopes.append(scope)
        if comment:
            self.comments.setdefault(scope, comment)
        for issue in issues:
            # an issue is identified by where IT is, not by where the change is applied: one
            # zone-wide record closes the same finding on every service of the domain, and
            # those are different findings
            if (issue.scope, issue.id) in self.counted:
                continue
            self.counted.add((issue.scope, issue.id))
            self.severities.append(issue.severity)

    def entry(self) -> PlanEntry:
        counts = {
            severity.value: self.severities.count(severity)
            for severity in Severity if severity in self.severities
        }
        # The comment shown is the first place's, in the order the places are listed, so the
        # entry can say whose it is. Distinct comments mean the sentence does not speak for
        # the whole group.
        target = next((scope for scope in self.scopes if scope in self.comments), "")
        return PlanEntry(
            kind=self.kind, change=self.change, comment=self.comments.get(target, ""),
            caveat_target=target, caveat_varies=len(set(self.comments.values())) > 1,
            severity=min(self.severities, key=severity_rank), closes=len(self.severities),
            by_severity=counts, scopes=tuple(self.scopes),
        )


def _issues(result: MailTargetResult) -> List[_Issue]:
    """Everything in one target that a change could close: the domain's own findings under
    the domain's name, and each service's findings and vulnerabilities under ``host:port``."""
    issues = [
        _Issue(result.target.raw, finding.id, finding.severity, finding.remediation)
        for finding in result.findings
    ]
    for endpoint in result.endpoints:
        where = f"{endpoint.host}:{endpoint.port}"
        issues.extend(
            _Issue(where, finding.id, finding.severity, finding.remediation)
            for finding in endpoint.findings
        )
        issues.extend(
            _Issue(where, match.id, match.severity, match.remediation)
            for match in endpoint.vulnerabilities
        )
    return issues


def _blocks(
    recommendations: Sequence[Recommendation],
) -> List[Tuple[Recommendation, str, str, Tuple[str, ...]]]:
    """Each block of recommendations as ONE change: its first entry, every line of it (one
    per line, in order), the comment and the ``closes``.

    A block is a comment followed by the lines it explains: the builders put both on the
    first line, and a line that follows without a comment of its own continues that block
    (Postfix's two ``*_protocols`` directives are one change, explained once). Applying one
    line of a block without the others closes nothing -- ``smtpd_tls_mandatory_protocols``
    alone leaves TLS 1.0 on offer -- so the plan lists the whole block as a single entry,
    never each line as if it closed the block's findings by itself.
    """
    blocks: List[Tuple[Recommendation, List[str], str, Tuple[str, ...]]] = []
    for entry in recommendations:
        line = entry.as_config_line()
        if entry.comment or not blocks:
            blocks.append((entry, [line] if line else [], entry.comment, entry.closes))
        elif line:
            blocks[-1][1].append(line)
    return [(first, "\n".join(lines), comment, closes)
            for first, lines, comment, closes in blocks]


def is_fleet(report: MailScanReport) -> bool:
    """Whether this run is a fleet, and so worth planning across.

    More than one target, or more than one service: a single domain is already a fleet here,
    because its mail runs on several exchangers offering several services, and one directive
    can close the same finding on all of them. A single service is not: its own findings and
    its own configuration block, a few lines below, already say everything the plan would.
    """
    return len(report.results) > 1 or sum(
        len(result.endpoints) for result in report.results) > 1


def remediation_plan(report: MailScanReport) -> List[PlanEntry]:
    """The run's changes, grouped by the change itself instead of by server, worst first.

    "Fix first" reads down the severities one server at a time, which is the wrong way round
    for a fleet: with sixty services what an operator needs is *which single change closes
    the most*, and today that has to be deduced by reading sixty sections. This groups every
    suggested change by the line that would be applied -- a configuration directive, a DNS
    record, or the prose of a change that is neither -- adds up what it closes wherever it
    applies, and orders by the worst severity it retires, then by how much it retires, then
    by how many places it applies in, then by the text, so the same data always produces the
    same plan.

    An entry shows one comment -- the one the first place it applies to was given -- and
    records whether the places were given different ones (:attr:`PlanEntry.caveat_varies`),
    because a comment names what stops being accepted and each server names what IT offers.

    A change is only a plan item when it actually closes something: the caveats a
    configuration block opens with (which software it was written for) say nothing about
    what to do and stay out. A finding whose own text says what to do but which no suggested
    change claims becomes an entry of its own, grouped by ``(finding id, remediation)`` --
    the plan would otherwise quietly lose the work that configuration cannot do.

    Empty for a single service (see :func:`is_fleet`), so every format shows the section on
    the same runs.
    """
    if not is_fleet(report):
        return []
    groups: Dict[Tuple[str, str, str], _Group] = {}

    def absorb(kind: str, change: str, comment: str, tag: str, scope: str,
               issues: Sequence[_Issue]) -> None:
        group = groups.get((kind, change, tag))
        if group is None:
            group = groups[(kind, change, tag)] = _Group(kind, change)
        group.add(scope, comment, issues)

    for result in report.results:
        issues = _issues(result)
        by_scope: Dict[str, List[_Issue]] = {}
        for issue in issues:
            by_scope.setdefault(issue.scope, []).append(issue)
        claimed: Set[Tuple[str, str]] = set()
        # A DNS record is published in the domain's zone, so the domain is where it applies,
        # even when what it closes sits on one of its services (a TLSA record's owner names
        # that service, and only that service's findings count against that record).
        owners = {f"{tlsa_owner(endpoint)} TLSA": f"{endpoint.host}:{endpoint.port}"
                  for endpoint in result.endpoints}
        for entry, line, comment, closes in _blocks(result.dns_records):
            named = owners.get(entry.directive)
            scoped = issues if named is None else (
                by_scope.get(result.target.raw, []) + by_scope.get(named, []))
            matched = [issue for issue in scoped if issue.id in closes]
            if not matched:
                continue
            claimed.update((issue.scope, issue.id) for issue in matched)
            absorb(PLAN_DNS if line else PLAN_ACTION, line or comment, comment if line else "",
                   "", result.target.raw, matched)
        for endpoint in result.endpoints:
            where = f"{endpoint.host}:{endpoint.port}"
            for _entry, line, comment, closes in _blocks(endpoint.recommendations):
                matched = [issue for issue in by_scope.get(where, ()) if issue.id in closes]
                if not matched:
                    continue
                claimed.update((issue.scope, issue.id) for issue in matched)
                absorb(PLAN_CONFIG if line else PLAN_ACTION, line or comment,
                       comment if line else "", "", where, matched)
        for issue in issues:
            if not issue.remediation or (issue.scope, issue.id) in claimed:
                continue
            absorb(PLAN_ACTION, issue.remediation, "", issue.id, issue.scope, [issue])
    entries = [group.entry() for group in groups.values()]
    entries.sort(key=lambda entry: (
        severity_rank(entry.severity), -entry.closes, -len(entry.scopes),
        entry.change, entry.kind,
    ))
    return entries


def plan_change(entry: PlanEntry, t: Translator) -> str:
    """The change itself, labelled with what it is -- a server directive, a DNS record or an
    action. Pasting a DNS record into a server's configuration is an expensive mistake, so
    every format says which of the three it is holding."""
    return t("rep.plan.change", kind=t(f"rep.plan.kind_{entry.kind}"), change=entry.change)


def plan_headline(entry: PlanEntry, number: int, t: Translator) -> str:
    """The labelled change with its place in the list, for the formats that number the
    entries themselves (the HTML gets its numbers from the ordered list)."""
    return t("rep.plan.item", n=number, change=plan_change(entry, t))


def plan_closes(entry: PlanEntry, t: Translator) -> str:
    """What applying the change closes: how many, and the worst of them."""
    key = "rep.plan.closes_one" if entry.closes == 1 else "rep.plan.closes_many"
    return t(key, n=entry.closes, severity=severity_label(t, entry.severity))


def plan_scopes(entry: PlanEntry, t: Translator) -> str:
    """Where the change applies, named with the common cap (:func:`named`). The names that
    fit are kept rather than replaced by a count: *which* servers is the half of the answer
    an operator acts on."""
    return t("rep.plan.targets", targets=named(entry.scopes, t))


def plan_caveat(entry: PlanEntry, t: Translator) -> str:
    """The warning that the comment above belongs to one place only, or empty when every
    place was given the same one (see :attr:`PlanEntry.caveat_varies`)."""
    if not entry.caveat_varies:
        return ""
    return t("rep.plan.caveat_varies", target=entry.caveat_target)


# --------------------------------------------------------------------------- #
# What drives the grade
# --------------------------------------------------------------------------- #


def _names(entries: Sequence[str]) -> str:
    """Every name behind a grade-driver reason: one service's detail, never cut."""
    return ", ".join(entries)


def _class_reason(cls: ClassAssessment, t: Translator) -> Optional[str]:
    category = cls.worst_category
    key = _CLASS_REASON_KEYS.get(category) if category is not None else None
    if key is None:
        return None
    if cls.key == "certificate":
        # the certificate class carries one entry whose notes list the defects
        entries = [entry.notes or entry.name for entry in cls.algorithms]
    else:
        entries = [entry.name for entry in cls.algorithms if entry.category is category]
    return t(key, label=class_name(t, cls.key), names=_names(entries))


def grade_driver(endpoint: EndpointResult, t: Translator) -> Optional[str]:
    """One line saying what the grade is down to: the cleartext state, the grade caps that
    fired, and the algorithm classes below "recommended". ``None`` for an ungraded service."""
    if not endpoint.grade:
        return None
    reasons: List[str] = []
    finding_ids = {finding.id for finding in endpoint.findings}
    # the cleartext states are read off the service itself as well as off the finding, so a
    # result carrying only the grade still explains it
    no_starttls = endpoint.implicit_tls is False and endpoint.starttls_advertised is False
    starttls_broken = bool(endpoint.starttls_advertised) and endpoint.starttls_accepted is False
    if "NO-STARTTLS" in finding_ids or no_starttls:
        finding_ids.add("NO-STARTTLS")
        reasons.append(t("rep.cap.no_starttls"))
    if "STARTTLS-BROKEN" in finding_ids or starttls_broken:
        finding_ids.add("STARTTLS-BROKEN")
        reasons.append(t("rep.cap.starttls_broken"))
    caps = list(endpoint.score.applied_caps) if endpoint.score is not None else []
    class_reasons = [
        (cls.key, cls.worst_category, _class_reason(cls, t)) for cls in endpoint.classes
    ]
    named_insecure = any(
        category is Category.INSECURE and key != "certificate"
        for key, category, reason in class_reasons if reason
    )
    certificate_capped = bool(_CERTIFICATE_CAPS & set(caps))
    certificate_insecure = any(
        key == "certificate" and category is Category.INSECURE
        for key, category, _reason in class_reasons
    )
    # the generic "an insecure algorithm is offered" is not echoed when a class reason below
    # names the very algorithms, or when the certificate cap already says what is insecure
    skip_generic = named_insecure or (certificate_insecure and certificate_capped)
    for cap in caps:
        if cap == "any_insecure_offered" and skip_generic:
            continue
        reasons.append(t(f"rep.cap.{cap}"))
    crypto_clean = True
    for key, _category, reason in class_reasons:
        if reason is None:
            continue
        if key == "certificate":
            if not certificate_capped:
                reasons.append(reason)
            continue
        crypto_clean = False
        reasons.append(reason)
    if not reasons:
        return t("rep.con.grade_driver_clean", grade=endpoint.grade)
    text = t("rep.con.grade_driver", grade=endpoint.grade, reasons="; ".join(reasons))
    non_certificate_caps = set(caps) - _CERTIFICATE_CAPS
    if skip_generic:
        non_certificate_caps.discard("any_insecure_offered")
    if certificate_capped and crypto_clean and not non_certificate_caps and \
            not finding_ids & {"NO-STARTTLS", "STARTTLS-BROKEN"}:
        text += " " + t("rep.con.grade_driver_crypto_ok")
    return text


def lower_first(text: str) -> str:
    """The first letter lowered, for a phrase that goes on inside a sentence; an acronym at
    the start (``NIST …``, ``SPF …``) is left as it is."""
    return text if text[1:2].isupper() else text[:1].lower() + text[1:]


def strength_level_word(strength: SecurityStrength) -> str:
    """The level as a word inside the sentence (``transitional``, ``transitorio``): the
    policy's label lowered, as every other state of the report and as the JSON carries it
    (a report saved by an older version may still hold it capitalised); any capital in HTML
    comes from the CSS."""
    return strength.level_label.lower()


def strength_line(endpoint: EndpointResult, t: Translator) -> Optional[str]:
    """"Strength: N bits — level (what the level means); limited by: ..." -- the effective
    security strength, its level with the policy's one-line explanation, and the classes that
    hold it down. ``None`` for a service whose strength was not computed."""
    strength = endpoint.strength
    if strength is None or strength.effective_bits is None:
        return None
    level = strength_level_word(strength)
    if strength.level_description:
        # the policy's explanation is a sentence of its own; inside the parentheses it runs
        # into the rest of the line, so its full stop is dropped rather than doubled and its
        # first letter lowered
        level += f" ({lower_first(strength.level_description.rstrip('.'))})"
    if not strength.limiting:
        return t("rep.con.strength_unlimited", bits=strength.effective_bits, level=level)
    items = ", ".join(class_name(t, key) for key in strength.limiting)
    return t("rep.con.strength", bits=strength.effective_bits, level=level, items=items)


# --------------------------------------------------------------------------- #
# The conformance outcomes, grouped for the report
# --------------------------------------------------------------------------- #


class ComplianceGroups(NamedTuple):
    """A service's (or domain's) conformance outcomes, failing first."""

    failing: List[ComplianceResult]
    passing: List[ComplianceResult]
    not_assessed: List[ComplianceResult]

    @property
    def rows(self) -> int:
        """How many lines the section takes: one per failing or not-assessed profile and per
        violation or requirement not checked, and one for the passing profiles together."""
        shown = self.failing + self.not_assessed
        return (
            len(shown) + sum(len(o.violations) + len(o.unverified) for o in shown)
            + (1 if self.passing else 0)
        )


def compliance_detail(outcome: ComplianceResult, t: Translator) -> List[str]:
    """Every reason behind one standard's outcome on one target, each said once and marked:
    each violation as ``item (reason)``, unmarked, then each requirement that could not be
    checked as "not verified: <text>" -- so it never reads as one more violation. The
    target's own detail, so never cut -- the CSV and the SARIF carry all of it. (A standard
    here has no caveats of its own: a requirement it could not check leaves it not
    assessed, never passed "conditional on" something.)"""
    return ([f"{v.subject} ({v.reason})" for v in outcome.violations]
            + [t("rep.detail.unverified", text=text) for text in outcome.unverified])


def group_compliance(outcomes: Sequence[ComplianceResult]) -> ComplianceGroups:
    """The outcomes split by status: the failing ones (what to read) come first, the passing
    ones are listed together on one line, the not-assessed ones likewise."""
    failing = [o for o in outcomes if o.status is ComplianceStatus.FAIL]
    passing = [o for o in outcomes if o.status is ComplianceStatus.PASS]
    not_assessed = [o for o in outcomes if o.status is ComplianceStatus.NOT_ASSESSED]
    return ComplianceGroups(failing, passing, not_assessed)


# --------------------------------------------------------------------------- #
# The domain's policy one-liners
# --------------------------------------------------------------------------- #


#: The fixed phrases the scanner writes into a target's error (scanner._resolve_hosts,
#: scan_target, _limit_reached), each with its catalogue key: what follows them (a lookup's
#: error, a host name) is the server's or the network's and stays as written.
_TARGET_ERROR_PHRASES = (
    ("the MX lookup failed, so no exchanger was scanned", "rep.terr.mx_failed"),
    ("lookups or requests without an answer", "rep.terr.lookups_failed"),
    ("DNS lookups failed", "rep.terr.lookups_failed"),  # the phrase of older reports
    ("SRV services not scanned", "rep.terr.srv_not_scanned"),
    ("an MX record names an invalid host", "rep.terr.mx_invalid_host"),
    ("an MX record names the root without being a null MX (RFC 7505)", "rep.terr.mx_root"),
    ("the MX lookup did not finish", "rep.terr.mx_unfinished"),
    ("the SRV discovery did not finish", "rep.terr.srv_unfinished"),
    ("the domain checks did not finish", "rep.terr.checks_unfinished"),
    ("the time limit of this check was reached", "rep.terr.time_limit"),
    ("the scan was cancelled", "rep.terr.cancelled"),
    (INVALID_TARGET, "rep.terr.invalid_target"),
)
_MX_CAP = re.compile(r"only the first (\d+) of (\d+) MX hosts were scanned \(not scanned: ")
#: The engine's text of a target whose scan raised: the target, then what the exception said
#: (in parentheses, after its class, in a report of an older version), which a person never
#: reads as the reason (it stays in ``error_detail``).
_INTERNAL = re.compile(re.escape(INTERNAL_ERROR) + r" (?P<target>\S+?)(?:: .*| \(.*\))?\Z",
                       re.DOTALL)


def dkim_error_text(error: str, t: Translator) -> str:
    """The DKIM selector lookup that failed (``selector: why``) in ``t``'s language, the same
    in every format (rules 40 and 56): the selector as it came, the reason translated."""
    return reason_text(error, t)


def target_error_text(error: str, t: Translator) -> str:
    """A target's error in ``t``'s language: the tool's own fixed phrases translated, the
    details (a lookup's error, the names) as they came (R4-08 of mail-BC)."""
    internal = _INTERNAL.match(error)
    if internal is not None:
        return t("rep.terr.internal", target=internal.group("target"))
    text = error
    for phrase, key in _TARGET_ERROR_PHRASES:
        text = text.replace(phrase, t(key))
    text = reason_text(text, t)  # the lookups' own reasons too (R5-06 of mail-BC)
    return _MX_CAP.sub(
        lambda match: t("rep.terr.mx_cap", shown=match.group(1), total=match.group(2)), text)


def policy_lines(policies: DomainPolicies, t: Translator) -> List[str]:
    """One line per published mail policy (SPF, DMARC, TLS-RPT, MTA-STS, DKIM, BIMI): the
    domain's technical detail, labelled and translated."""
    lines: List[str] = []
    none = t("rep.val.none")

    def absent(label: str, policy: object) -> str:
        """``LABEL: (none)``, or ``LABEL: not checked (why)`` when the lookup got no answer:
        a failed lookup is never "none" (R4-07 of mail-BC)."""
        if lookup_failed(policy):
            return t("rep.pol.unchecked", label=label,
                     reason=reason_text(getattr(policy, "error", ""), t))
        return f"{label}: {none}"

    spf = policies.spf
    if spf is not None:
        if not spf.present:
            lines.append(absent("SPF", spf))
        else:
            marks = t("rep.pol.spf_multiple") if spf.multiple_records else ""
            if spf.exceeds_lookup_limit:
                marks += t("rep.pol.spf_lookups")
            if spf.lookup_errors:
                # An include or redirect got no answer: the record was not evaluated, and its
                # "all" and lookup count are those of a cut walk (R5-05 of mail-BC).
                lines.append(t("rep.pol.spf_unevaluated", reasons="; ".join(
                    reason_text(error, t) for error in spf.lookup_errors)))
            elif not spf.all_qualifier:
                # No "all" term (nor one reached by redirect): the result is neutral. "all" alone
                # is SPF for +all, so it is never printed for a record that has none.
                lines.append(t("rep.pol.spf_no_all", count=spf.lookup_count, marks=marks))
            else:
                lines.append(t("rep.pol.spf", qualifier=spf.all_qualifier,
                               count=spf.lookup_count, marks=marks))
    dmarc = policies.dmarc
    if dmarc is not None:
        if not dmarc.present:
            lines.append(absent("DMARC", dmarc))
        else:
            sp = f" sp={dmarc.subdomain_policy}" if dmarc.subdomain_policy else ""
            # aspf/adkim default to relaxed (r) when absent; show the effective alignment
            alignment = f" aspf={dmarc.aspf or 'r'} adkim={dmarc.adkim or 'r'}"
            lines.append(f"DMARC: p={dmarc.policy or '?'}{sp}{alignment}")
    tlsrpt = policies.tlsrpt
    if tlsrpt is not None:
        lines.append(t("rep.pol.tlsrpt_present") if tlsrpt.present else absent("TLS-RPT", tlsrpt))
    mtasts = policies.mtasts
    if mtasts is not None:
        if not mtasts.present:
            lines.append(absent("MTA-STS", mtasts))
        elif not mtasts.policy_fetched:
            reason = reason_text(mtasts.error, t) if mtasts.error else t("rep.val.unknown_reason")
            lines.append(t("rep.pol.mtasts_not_fetched", reason=reason))
        else:
            age = f", max_age={mtasts.max_age}" if mtasts.max_age is not None else ""
            lines.append(f"MTA-STS: mode={mtasts.mode or '?'}{age}")
    if not policies.dkim and policies.dkim_error is not None:
        lines.append(t("rep.pol.unchecked", label="DKIM",
                       reason=dkim_error_text(policies.dkim_error, t)))
    elif not policies.dkim:
        lines.append(t("rep.pol.dkim_none"))
    else:
        for key in policies.dkim:
            if key.revoked:
                state = t("rep.pol.dkim_revoked")
            elif key.error:
                state = reason_text(key.error, t)
            else:
                testing = t("rep.pol.dkim_testing") if key.testing else ""
                state = f"{key.key_type} {key.key_bits or '?'}{testing}"
            lines.append(f"DKIM({key.selector}): {state}")
    bimi = policies.bimi
    if bimi is not None:
        if not bimi.present:
            lines.append(absent("BIMI", bimi))
        else:
            mark = f", VMC {bimi.authority}" if bimi.authority else t("rep.pol.bimi_no_vmc")
            lines.append(f"BIMI: {bimi.location or t('rep.pol.bimi_no_logo')}{mark}")
    return lines


def mx_line(result: MailTargetResult, t: Translator) -> str:
    """``preference exchange, ...`` for the domain's MX records (a null MX named as such)."""
    return ", ".join(
        f"{record.preference} {record.exchange or t('rep.val.null_mx')}"
        for record in result.mx_records
    )


# --------------------------------------------------------------------------- #
# The readable technical detail
# --------------------------------------------------------------------------- #


class DetailLine(NamedTuple):
    """One line of the technical detail: its nesting depth and its text."""

    depth: int
    text: str


def _not_measured(endpoint: EndpointResult, item: str, t: Translator) -> Optional[str]:
    """``not measured (why)`` for an ``item`` of the service's ``unmeasured``, else ``None``:
    what was not measured is never written as "none" (R11-04)."""
    if item not in endpoint.unmeasured:
        return None
    return t("rep.val.not_measured", reason=unmeasured_reason(t, endpoint, item))


def _measured(endpoint: EndpointResult, item: str, text: str, empty: bool,
              t: Translator) -> str:
    """``text`` (what was measured of ``item``), said as not measured when ``item`` is in the
    service's ``unmeasured``: instead of an empty list, or after a partial one (R11-04,
    R12-02)."""
    missing = _not_measured(endpoint, item, t)
    if missing is None:
        return text
    return missing if empty else t("rep.val.partly_measured", measured=text, missing=missing)


def _categorised(cls: Optional[ClassAssessment], fallback: Sequence[str], t: Translator) -> str:
    """Every entry of a class with its category, or the raw names when the class was not
    assessed (a service that never reached grading)."""
    if cls is not None and cls.algorithms:
        return ", ".join(
            f"{entry.name} ({category_label(t, entry.category)})" for entry in cls.algorithms
        )
    return ", ".join(fallback) if fallback else t("rep.val.none")


def _note_lines(cls: Optional[ClassAssessment], depth: int) -> List[DetailLine]:
    if cls is None:
        return []
    return [DetailLine(depth, f"{entry.name}: {entry.notes}")
            for entry in cls.algorithms if entry.notes]


def _cipher_lines(
    cls: Optional[ClassAssessment], endpoint: EndpointResult, t: Translator, notes: bool,
) -> List[DetailLine]:
    """The cipher suites grouped by category (recommended first), one line per group."""
    lines = [DetailLine(0, t("rep.det.ciphers", count=len(endpoint.cipher_suites)))]
    if cls is None or not cls.algorithms:
        raw = ", ".join(suite.name for suite in endpoint.cipher_suites) or t("rep.val.none")
        lines.append(DetailLine(1, sentence_case(_measured(endpoint, "ciphers", raw,
                                                           not endpoint.cipher_suites, t))))
        return lines
    for category in Category:
        names = [entry.name for entry in cls.algorithms if entry.category is category]
        if names:
            lines.append(DetailLine(1, f"{upper_first(category_label(t, category))}: "
                                       f"{', '.join(names)}"))
    missing = _not_measured(endpoint, "ciphers", t)
    if missing is not None:  # some measured, the rest not: said (R12-02)
        lines.append(DetailLine(1, upper_first(missing)))
    if notes:
        lines.extend(_note_lines(cls, 1))
    return lines


def _certificate_lines(endpoint: EndpointResult, t: Translator) -> List[DetailLine]:
    chain = endpoint.certificate
    if chain is None:
        return []
    lines: List[DetailLine] = []
    leaf = chain.leaf
    if leaf is not None:
        key = f"{leaf.key_type} {leaf.key_bits or ''}".strip()
        if leaf.curve:
            key += f" {leaf.curve}"
        lines.append(DetailLine(0, t("rep.det.certificate", subject=leaf.subject, keyinfo=key)))
        if chain.hostname_matches is None:
            match = t("rep.val.unchecked")
        elif chain.hostname_matches:
            match = t("rep.val.yes")
        else:
            match = t("rep.val.no")
        lines.append(DetailLine(1, t("rep.det.cert_host", value=match)))
        lines.append(DetailLine(1, t("rep.det.cert_trust",
                                     value=t(f"rep.trust.{chain.trust.value}"))))
        if leaf.not_after is not None:
            date = time.strftime("%Y-%m-%d", time.gmtime(leaf.not_after))
            lines.append(DetailLine(1, t("rep.det.cert_expires", date=date)))
        if chain.stapled_ocsp:
            lines.append(DetailLine(1, t("rep.det.cert_ocsp",
                                         status=revocation_status(t, chain.stapled_ocsp))))
        if leaf.sct_count:
            lines.append(DetailLine(1, t("rep.det.cert_ct", verified=leaf.verified_scts,
                                         count=leaf.sct_count)))
        if leaf.serial:
            lines.append(DetailLine(1, t("rep.det.cert_serial", serial=leaf.serial)))
        if leaf.sans or leaf.ip_sans:
            # Its addresses too: a SAN of only iPAddress entries is a SAN, not "none".
            lines.append(DetailLine(1, t("rep.det.cert_sans",
                                         items=", ".join(list(leaf.sans) + list(leaf.ip_sans)))))
    if len(chain.certificates) > 1:
        chain_names = " -> ".join(cert.subject for cert in chain.certificates[1:])
        lines.append(DetailLine(1, t("rep.det.chain", items=chain_names)))
    lines.append(DetailLine(1, t("rep.det.chain_status",
                                 signatures=flag_label(t, chain.signatures_valid),
                                 complete=flag_label(t, chain.complete))))
    if chain.aia_completed:
        lines.append(DetailLine(1, t("rep.det.chain_aia")))
    revocation = chain.revocation
    if revocation is not None and revocation.checked:
        lines.append(DetailLine(1, t("rep.det.revocation",
                                     ocsp=revocation_status(t, revocation.ocsp),
                                     crl=revocation_status(t, revocation.crl))))
    for status in chain.intermediate_revocations:
        subject = status.subject or t("rep.val.unnamed")
        if status.ocsp or status.crl:
            lines.append(DetailLine(1, t("rep.det.revocation_intermediate", subject=subject,
                                         ocsp=revocation_status(t, status.ocsp),
                                         crl=revocation_status(t, status.crl))))
        elif not status.checked:
            # Not asked: the issuer was not at hand. Said, never read as "good".
            lines.append(DetailLine(1, t("rep.det.revocation_no_issuer", subject=subject)))
        else:
            # Asked, no answer (the network's error, as it came): said, never read as "good".
            lines.append(DetailLine(1, t("rep.det.revocation_unchecked", subject=subject,
                                         error=reason_text(status.error, t)
                                         if status.error else "-")))
    for skipped in chain.skipped_urls:
        lines.append(DetailLine(1, t("rep.det.urls_skipped", subject=skipped.subject,
                                     named=skipped.named, kind=skipped.kind,
                                     tried=skipped.tried)))
    if chain.signature_note:
        lines.append(DetailLine(1, t("rep.det.chain_note",
                                     text=chain_note_text(t, chain.signature_note))))
    return lines


def _feature_lines(features: TlsFeatures, t: Translator) -> List[DetailLine]:
    lines = [DetailLine(0, t("rep.det.features"))]
    for attribute, label_key in _FEATURES:
        value = getattr(features, attribute)
        # each feature heads its own line, so its name takes a capital; its state does not
        lines.append(DetailLine(1, f"{upper_first(t(label_key))}: {flag_label(t, value)}"))
    compression = t(f"rep.compression.{features.compression.value}")
    lines.append(DetailLine(1, f"{upper_first(t('rep.feat.compression'))}: {compression}"))
    if features.client_cert_requested:
        state = t("rep.mtls.required") if features.client_cert_required else t("rep.mtls.requested")
        lines.append(DetailLine(0, t("rep.det.mtls", value=state)))
    modes = [t(key) for key, on in (("rep.resumption.id", features.session_resumption_id),
                                    ("rep.resumption.ticket", features.session_resumption_ticket))
             if on]
    if modes:
        lines.append(DetailLine(0, t("rep.det.resumption", items=", ".join(modes))))
    return lines


def tls_auth_unread_reason(endpoint: EndpointResult, t: Translator) -> str:
    """Why the SASL mechanisms inside TLS were not read, in the reader's language (``other``
    for a reason this version does not know, from a report written by a newer one)."""
    code = endpoint.tls_auth_unread
    known = code if code in TLS_AUTH_UNREAD_REASONS else "other"
    return t(f"rep.tls_auth_unread.{known}")


def probes_not_tested_text(endpoint: EndpointResult, t: Translator) -> str:
    """The active probes that asked nothing of the service, each with why, in the reader's
    language: ``Heartbleed (the server did not complete ...)``. A probe or a reason this version
    does not know (a report written by a newer one) is named as it came, or as ``other``."""
    known = [probe for probe in UNTESTED_PROBES if probe in endpoint.probes_not_tested]
    others = sorted(probe for probe in endpoint.probes_not_tested if probe not in known)
    items = []
    for probe in known + others:
        code = endpoint.probes_not_tested[probe]
        reason = t(f"rep.probe_untested.{code if code in PROBE_NOT_TESTED_REASONS else 'other'}")
        name = t(f"rep.probe.{probe}") if probe in UNTESTED_PROBES else probe
        items.append(f"{name} ({reason})")
    return "; ".join(items)


def technical_detail(
    endpoint: EndpointResult, t: Translator, *, notes: bool = False,
) -> List[DetailLine]:
    """Every measured fact about a service that reached TLS, readable and labelled -- nothing
    summarised away. ``notes`` adds the policy's per-algorithm explanation under each class."""
    classes = {cls.key: cls for cls in endpoint.classes}
    lines: List[DetailLine] = []
    if endpoint.banner:
        lines.append(DetailLine(0, t("rep.det.banner", text=endpoint.banner)))
        software = parse_greeting(endpoint.banner)
        if software is not None:
            # No version-based match is not "no known vulnerability": say what was compared.
            lines.append(DetailLine(1, t("rep.det.version_coverage",
                                         software=software.describe())))
    if endpoint.capabilities:
        lines.append(DetailLine(0, t("rep.det.capabilities",
                                     items=", ".join(endpoint.capabilities))))
    if endpoint.auth_mechanisms:
        lines.append(DetailLine(0, t("rep.det.auth", items=", ".join(endpoint.auth_mechanisms))))
    if endpoint.tls_auth_mechanisms:
        lines.append(DetailLine(0, t("rep.det.tls_auth",
                                     items=", ".join(endpoint.tls_auth_mechanisms))))
    if endpoint.tls_auth_unread is not None:
        lines.append(DetailLine(0, t("rep.det.tls_auth_unread",
                                     reason=tls_auth_unread_reason(endpoint, t))))
    if endpoint.probes_not_tested:
        lines.append(DetailLine(0, t("rep.det.probes_not_tested",
                                     items=probes_not_tested_text(endpoint, t))))
    supported = [support.name for support in endpoint.protocols if support.supported]
    versions = _measured(endpoint, "protocols",
                         _categorised(classes.get("protocol"), supported, t), not supported, t)
    lines.append(DetailLine(0, t("rep.det.protocols", items=versions)))
    if notes:
        lines.extend(_note_lines(classes.get("protocol"), 1))
    lines.extend(_cipher_lines(classes.get("cipher"), endpoint, t, notes))
    if endpoint.groups or "group" in classes or "groups" in endpoint.unmeasured:
        group_names = [group.name for group in endpoint.groups]
        lines.append(DetailLine(0, t("rep.det.groups", items=_measured(
            endpoint, "groups", _categorised(classes.get("group"), group_names, t),
            not group_names, t))))
        if notes:
            lines.extend(_note_lines(classes.get("group"), 1))
    if endpoint.post_quantum.value != "unknown":
        lines.append(DetailLine(0, t("rep.det.pq",
                                     status=t(f"rep.pq.{endpoint.post_quantum.value}"))))
    if (endpoint.signature_algorithms or "signature" in classes
            or "signatures" in endpoint.unmeasured):
        lines.append(DetailLine(0, t("rep.det.signatures", items=_measured(
            endpoint, "signatures",
            _categorised(classes.get("signature"), endpoint.signature_algorithms, t),
            not endpoint.signature_algorithms, t))))
        if notes:
            lines.extend(_note_lines(classes.get("signature"), 1))
    lines.extend(_certificate_lines(endpoint, t))
    if notes:
        lines.extend(_note_lines(classes.get("certificate"), 1))
    dane = endpoint.dane
    if dane is not None and dane.records:
        match = {True: "match", False: "no-match", None: "unknown"}[dane.matches]
        dnssec = {True: "ok", False: "unsigned", None: "unknown"}[dane.dnssec_validated]
        lines.append(DetailLine(0, t("rep.det.dane", match=t(f"rep.dane.{match}"),
                                     dnssec=t(f"rep.dnssec.{dnssec}"))))
    caa = endpoint.caa
    if caa is not None and caa.records:
        critical = " " + t("rep.caa.critical")
        records = [f"{r.tag}={r.value}{critical if r.flags & 0x80 else ''}"
                   for r in caa.records]
        lines.append(DetailLine(0, t("rep.det.caa", items=", ".join(records))))
    if endpoint.features is not None:
        lines.extend(_feature_lines(endpoint.features, t))
    return lines


class Unchecked(NamedTuple):
    """One thing the run did not check: a stable ``kind`` a machine format keys on
    (``active-probes``, ``trust``, ``incomplete``, ``dnssec``, ``tls-auth``, ``target-error``),
    the ``where``
    it applies to (empty for the whole run) and the sentence a reader is told."""

    kind: str
    where: Tuple[str, ...]
    text: str


#: How many names a global list or notice gives before it counts the rest ("and N more"):
#: the one cap of every format, the inventory and the web (served as ``list_limit``).
LIST_LIMIT = 5
_UNCHECKED_NAMED = LIST_LIMIT
_Place = TypeVar("_Place")


def capped(places: Sequence[_Place]) -> Tuple[List[_Place], int]:
    """The places a global line names, and how many it leaves out: at most
    :data:`LIST_LIMIT`. Every notice and every report-wide list -- of services, targets,
    findings or standards -- in every format, the inventory and the web, is capped through
    here and nowhere else (R15-01, R16-01, R18-01)."""
    return list(places[:_UNCHECKED_NAMED]), max(0, len(places) - _UNCHECKED_NAMED)


def named(places: Sequence[str], t: Translator, separator: str = ", ") -> str:
    """:func:`capped`, as a sentence: the first ones and "and N more"."""
    shown, remaining = capped(places)
    text = separator.join(shown)
    return f"{text} {t('rep.val.and_more', n=remaining)}" if remaining else text


_named = named


def unchecked(report: MailScanReport, t: Translator, *, web: bool = False) -> List[Unchecked]:
    """What the run did NOT check -- the one source every format reads, so none of them can
    say less than another: the active probes not run, chains not validated (``--no-trust``),
    services scanned only in part, DNSSEC that could not be validated (where nothing is called
    broken or unsigned), SASL mechanisms inside TLS that could not be read and active probes
    that asked nothing (R5-01). A report that
    does not say (``None``) gets no notice for that: it cannot know."""
    notices: List[Unchecked] = []
    if report.active_probes is False:
        notices.append(Unchecked(
            "active-probes", (), t("rep.html.active_off_title") + " "
            + t("rep.html.active_off_web" if web else "rep.html.active_off_cli")))
    services = [endpoint for result in report.results for endpoint in result.endpoints]
    if report.trust_evaluated is False:
        # No store at all (no system bundle) is not the operator's --no-trust: said as such.
        no_store = any("trust" in endpoint.unmeasured for endpoint in services)
        notices.append(Unchecked(
            "trust", (), t("rep.notice.no_store" if no_store else "rep.notice.no_trust")))
    incomplete = tuple(f"{e.host}:{e.port}" for e in services if e.incomplete)
    if incomplete:
        notices.append(Unchecked(
            "incomplete", incomplete,
            t("rep.notice.incomplete_one" if len(incomplete) == 1
              else "rep.notice.incomplete_many", n=len(incomplete))))
    dnssec = tuple(
        [result.target.raw for result in report.results
         if any(finding.id == "DNSSEC-UNVERIFIED" for finding in result.findings)]
        + [f"{e.host}:{e.port}" for e in services
           if any(finding.id == "DANE-UNVERIFIED" for finding in e.findings)])
    if dnssec:
        notices.append(Unchecked("dnssec", dnssec,
                                 t("rep.notice.dnssec_unverified", items=_named(dnssec, t))))
    unread = tuple(f"{e.host}:{e.port}" for e in services if e.tls_auth_unread is not None)
    if unread:
        notices.append(Unchecked("tls-auth", unread,
                                 t("rep.notice.tls_auth_unread", items=_named(unread, t))))
    untested_services = [e for e in services if e.probes_not_tested]
    if untested_services:
        # The probes that really asked nothing, by service, with why -- the same words as the
        # service detail: never a fixed list (R14-02).
        notices.append(Unchecked(
            "probes-not-tested", tuple(f"{e.host}:{e.port}" for e in untested_services),
            t("rep.notice.probes_not_tested", items=_named(
                [f"{e.host}:{e.port}: {probes_not_tested_text(e, t)}"
                 for e in untested_services], t, "; "))))
    # A target that could not be scanned whole (its MX lookup, an MX or SRV name, the domain
    # checks not finished): the run exits 3, and every format says it (R3-04).
    # A target of which nothing could be scanned (no service answered, no domain checks) is
    # not "scanned in part": said apart, as not scanned (rule 33).
    unscanned = not_scanned_places(report, t)
    notices += [Unchecked(
        "target-not-scanned", tuple(place for place, _error in unscanned),
        t("rep.notice.target_not_scanned", items=_named(
            [f"{place}: {error}" for place, error in unscanned], t, "; ")))] if unscanned else []
    failed = [result for result in report.results if result.error and not not_scanned(result)]
    if failed:
        notices.append(Unchecked(
            "target-error", tuple(result.target.raw for result in failed),
            t("rep.notice.target_error", items=_named(
                [f"{result.target.raw}: {target_error_text(result.error or '', t)}"
                 for result in failed], t, "; "))))
    # A standard asked for that no target could be judged on (none of them was scanned):
    # never left out as if it had passed (rule 32).
    unjudged = unjudged_profiles(report)
    notices += [Unchecked(
        "profiles-unassessed", (),
        t("rep.notice.profiles_unassessed", items=_named(
            [f"{name} ({pid})" for pid, name in unjudged], t)))
    ] if unjudged else []
    return notices


def unjudged_profiles(report: MailScanReport) -> List[Tuple[str, str]]:
    """The standards the run asked for that no target could be judged on (none of them was
    scanned), as ``(id, official name)``: not assessed, said in every format (rule 37)."""
    judged = {o.profile_id for result in report.results
              for o in [*result.compliance, *(o for e in result.endpoints for o in e.compliance)]}
    unjudged = [pid for pid in dict.fromkeys(report.profiles_evaluated) if pid not in judged]
    names = {pid: profile.name for pid, profile in load_profiles().items()} if unjudged else {}
    return [(pid, names.get(pid.split("@")[0], pid)) for pid in unjudged]


not_scanned = target_not_scanned


def not_scanned_places(report: MailScanReport, t: Translator) -> List[Tuple[str, str]]:
    """Everything that could not be scanned, as ``(place, error in t's language)``: each
    target of which nothing was scanned (by its own error) and each service that did not
    answer -- one kind, ``target-not-scanned``, whatever the cause (rule 41)."""
    return ([(result.target.raw, target_error_text(result.error, t))
             for result in report.results if result.error and not_scanned(result)]
            + [(f"{e.host}:{e.port}", service_error_text(e, t))
               for result in report.results for e in result.endpoints if not e.reachable])



def active_probes_state(report: MailScanReport) -> str:
    """Whether the active probes ran, as the machine formats spell it: ``run``, ``not-run``,
    or empty for a report that does not say (a reanalysis, an older report)."""
    return {True: "run", False: "not-run", None: ""}[report.active_probes]


def trust_state(report: MailScanReport) -> str:
    """Whether certificate chains were validated: ``evaluated``, ``not-evaluated``
    (``--no-trust``), or empty for a report that does not say."""
    return {True: "evaluated", False: "not-evaluated", None: ""}[report.trust_evaluated]


def unchecked_notices(report: MailScanReport, t: Translator, *, web: bool = False) -> List[str]:
    """The sentences of :func:`unchecked`, for the human formats."""
    return [notice.text for notice in unchecked(report, t, web=web)]
