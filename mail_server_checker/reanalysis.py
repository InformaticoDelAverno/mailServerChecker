"""Re-judging a stored report with today's policy, without touching the network.

When an algorithm falls out of favour, a CVE lands or a rule changes, the question is
whether the estate still passes -- and answering it by re-scanning needs access, permission
and a window. But a JSON report does not only record verdicts: it records the **raw
observations** a scan wrote down (the protocol versions and cipher suites a service offered,
its certificate, its DANE and CAA state, and the SPF/DKIM/DMARC/MTA-STS/TLS-RPT the domain
published). Those can be judged again, here, offline.

Two rules hold this together, and they matter more than the feature:

1. **A re-judged report can never pass as a fresh one.** The report keeps the *original*
   scan's date, every human format opens with a banner naming the source file and that date,
   and the JSON carries it all under ``reanalysed_from``. An audit dated today over
   observations from six months ago, unmarked, is a lie with a report's formatting.
2. **What cannot be recalculated is declared, never omitted.** A check whose raw observation
   is not in the document -- the probe did not run then, or the schema of the day had no
   field for it -- is recorded as *not re-evaluated* (:class:`~.models.UnjudgedCheck`) and
   never reported as clean. This matters most for anything that rests on authenticated DNS:
   if a report did not record whether an answer was DNSSEC-authentic, nothing here may claim
   again that it was.

What *is* re-judged is everything the policy decides: the per-service grade, verdict,
strength, algorithm classes, findings and passively-detected vulnerabilities
(:mod:`assessment`), the domain's published-policy findings (:mod:`policy_findings`), the
suggested configuration and DNS records, and the conformance profiles asked for. What is
carried forward untouched -- with its check declared -- is everything the engine here cannot
raise: the findings that came from a live DNS or HTTPS lookup, the crafted active probes, and
anything a plugin contributed.
"""

from __future__ import annotations

import dataclasses
import json
import re
from enum import Enum
from pathlib import Path
from typing import (
    Any,
    Callable,
    Dict,
    List,
    Optional,
    Sequence,
    Tuple,
    Union,
    get_args,
    get_origin,
)
from typing import get_type_hints as _get_type_hints

from . import (
    assessment,
    compliance,
    domain_findings,
    policy_findings,
    remediation,
    scanner,
)
from .compare import CompareError, load_baseline
from .errors import TranslatableError, expected
from .i18n import DEFAULT_LANGUAGE, Translator
from .messages import MESSAGES
from .models import (
    ALGORITHM_CLASSES,
    SCHEMA_VERSION,
    Category,
    EndpointResult,
    Finding,
    MailScanReport,
    MailTargetResult,
    ReanalysedSource,
    ReanalysisProvenance,
    UnjudgedCheck,
    VulnerabilityMatch,
    now_iso,
    severity_rank,
)
from .plugins import runner
from .policy import Policy
from .reporting.json_report import to_jsonable

__all__ = ["ReanalysisError", "load_document", "read_baseline", "read_report", "reanalyse",
           "rejudge"]


class ReanalysisError(TranslatableError):
    """A stored report could not be read, or is not one this version understands.

    Said in the language of the run, in one shape: ``<where>: <what is wrong>``, where
    ``where`` is the dotted path inside the document (data, never translated) -- or, for a
    field of the wrong kind, the sentence every tool of the family says it with, which names
    the field itself (``err.file.expected``).
    """

    def __init__(self, key: str, *, where: str = "", **arguments: Any) -> None:
        super().__init__(key, **arguments)
        self.where = where

    def within(self, outer: str) -> ReanalysisError:
        """The same error, located inside ``outer`` (``results[0]``)."""
        return ReanalysisError(self.key, where=".".join(part for part in (outer, self.where)
                                                        if part), **self.arguments)

    def localised(self, t: Translator) -> str:
        if self.key == "err.file.expected":
            return t(self.key, field=self.where)
        words = {name: value.localised(t) if isinstance(value, TranslatableError) else value
                 for name, value in self.arguments.items()}
        text = t(self.key, **words)
        return f"{self.where}: {text}" if self.where else text

    def __str__(self) -> str:
        return self.localised(_ENGLISH)


_ENGLISH = Translator(DEFAULT_LANGUAGE, MESSAGES)


# --------------------------------------------------------------------------- #
# Reading the document
# --------------------------------------------------------------------------- #


#: The refusal of each kind of stored report that cannot be used: the report to reanalyse,
#: and the reference report of ``--compare``. Both read through :func:`read_report`.
UNREADABLE_REANALYSIS = "rean.err.unreadable"
UNREADABLE_BASELINE = "cmp.err.unreadable"


def load_document(path: Path, unreadable: str = UNREADABLE_REANALYSIS
                  ) -> Tuple[Dict[str, Any], int]:
    """Read one stored report and the schema version it declares.

    The reading itself is :func:`compare.load_baseline`, and the version check is added
    here: a document declaring a version this build does not understand is refused by
    name, one declaring none is refused as such (every report this tool writes carries the
    key), and one whose version is not a whole number -- what this tool writes -- is refused
    as a field of the wrong kind (R23-mail-06). ``unreadable`` is the refusal's key, the
    reference report's or the report to reanalyse's.
    """
    try:
        report = load_baseline(path)
    except CompareError as exc:
        # the same refusal, said for this operation: which report, then why
        raise ReanalysisError(unreadable, path=str(path),
                              reason=exc.arguments["reason"]) from exc
    if "schema_version" not in report:
        # every report this tool writes carries it: one without it is refused, never read
        # as a shape older than the key (R22-mail-03)
        raise ReanalysisError(unreadable, path=str(path),
                              reason=TranslatableError("rean.err.no_schema"))
    declared = report["schema_version"]
    if not isinstance(declared, int) or isinstance(declared, bool):
        # ``"1"`` is not the version this tool writes, nor is ``null``: never "schema_version
        # 1 unsupported" for what reads as the one supported (R23-mail-06)
        raise ReanalysisError(unreadable, path=str(path),
                              reason=expected("schema_version"))
    if not 1 <= declared <= SCHEMA_VERSION:
        shown = str(declared)  # as it reads, never in quotes; a long one by its start
        raise ReanalysisError(unreadable, path=str(path), reason=ReanalysisError(
            "rean.err.schema", declared=shown if len(shown) <= 40 else shown[:39] + "…"))
    if not isinstance(report.get("results"), list):
        # ``"results": null`` is no list of results: no report of this tool (R23)
        raise ReanalysisError(unreadable, path=str(path),
                              reason=TranslatableError("err.file.not_report"))
    return report, declared


#: One stored target, read back: the result, and the paths the document did not carry --
#: the domain's own, and each endpoint's.
ReadTarget = Tuple[MailTargetResult, List[str], Dict[int, List[str]]]


def read_report(
    path: Path, policy: Policy, *, unreadable: str = UNREADABLE_REANALYSIS,
    profiles: Sequence[compliance.Profile] = (), t: Optional[Translator] = None,
) -> Tuple[Dict[str, Any], int, List[ReadTarget]]:
    """Read one stored report and judge its targets again under ``policy``: the document,
    its schema version and each target re-judged with its gaps.

    The ONE validation of a stored report: ``--reanalyse`` keeps what it returns, and
    ``--compare`` reads its reference report through here too and keeps only the document,
    so both refuse the same documents, with the same words, in the same order (R23-mail-05,
    R23-mail-14): the file, the shape :func:`compare.load_baseline` checks, the schema
    version, every field of every target with its type, and a value the engine still cannot
    judge. ``unreadable`` names which of the two reports could not be used.
    """
    translator = t if t is not None else _ENGLISH
    document, declared = load_document(path, unreadable)
    # Whether the crafted probes ran is a fact of the scan, kept from the source (R3-05).
    active = _recorded_flag(document, "active_probes")
    targets: List[ReadTarget] = []
    for index, raw in enumerate(document["results"]):
        try:
            result, domain_gaps, endpoint_gaps = _read_target(raw, index)
        except ReanalysisError as exc:
            # with several reports, which one is wrong is half of the answer (R19-04),
            # said in the words every unreadable input file is (R20)
            raise ReanalysisError(unreadable, path=str(path), reason=exc) from exc
        for position, endpoint in enumerate(result.endpoints):
            # A report of an older version records whether the probes ran only once, for
            # the whole run: each service takes that flag, which is then no gap.
            if endpoint.active_probes is None and active is not None:
                endpoint.active_probes = active
                endpoint_gaps[position] = [
                    gap for gap in endpoint_gaps.get(position, []) if gap != "active_probes"]
        try:
            _reanalyse_target(result, policy, profiles, translator)
        except (TypeError, AttributeError, ValueError, KeyError, IndexError,
                OverflowError) as exc:
            # Every field had its type; a value the engine still cannot judge (a protocol
            # name it never wrote, a negative size) is the document's fault: not a report
            # this tool wrote, said in the family's words -- never Python's (R21).
            raise ReanalysisError(unreadable, path=str(path), reason=(
                ReanalysisError("err.file.not_report", where=f"results[{index}]"))) from exc
        targets.append((result, domain_gaps, endpoint_gaps))
    return document, declared, targets


def read_baseline(path: Path, config: Optional[Path] = None) -> Dict[str, Any]:
    """The reference report of ``--compare``, validated exactly as a report to reanalyse is
    (:func:`read_report`) under the policy of the run, refused in the reference report's
    words; the document, as the comparison reads it."""
    document, _declared, _targets = read_report(
        path, Policy.load(path=config), unreadable=UNREADABLE_BASELINE)
    return document


# --------------------------------------------------------------------------- #
# Turning the document back into the model tree
# --------------------------------------------------------------------------- #


class _Reader:
    """Rebuilds a dataclass tree from its JSON form, remembering what was absent.

    The exact inverse of :func:`reporting.json_report.to_jsonable`, with one addition that
    is the whole point: every field the document does not carry is recorded in
    :attr:`missing` by its dotted path. An absent field is not the same as one recorded as
    ``null`` -- the second is an observation ("nothing was seen"), the first is a gap ("this
    build looks for something the writer never wrote") -- so only the first is a gap, and
    only gaps become declared, unjudged checks.

    A field the document lacks that has *no default* is not a gap but a broken document:
    there is no honest value to stand in for it, so it is refused.
    """

    def __init__(self) -> None:
        self.missing: List[str] = []

    def read(self, cls: type, data: Any, path: str = "") -> Any:
        """Build ``cls`` from ``data``, collecting the absent fields' paths."""
        _expect(isinstance(data, dict), path)
        hints = _hints(cls)
        kwargs: Dict[str, Any] = {}
        for spec in dataclasses.fields(cls):
            here = f"{path}.{spec.name}" if path else spec.name
            if spec.name not in data:
                if (spec.default is dataclasses.MISSING
                        and spec.default_factory is dataclasses.MISSING):
                    raise ReanalysisError("rean.err.required", where=here)
                self.missing.append(here)
                continue
            kwargs[spec.name] = self._value(hints[spec.name], data[spec.name], here)
            if (cls.__name__, spec.name) in _TIMESTAMP_FIELDS:
                _check_timestamp(kwargs[spec.name], here)
        return cls(**kwargs)

    def _value(self, hint: Any, raw: Any, path: str) -> Any:
        """``raw`` as a value of ``hint``, checked: a stored report is read like any input, so
        a field of the wrong type (a number where a name goes, a list where a banner goes) is
        refused here by its path -- it used to reach the engine and end in a traceback."""
        origin = get_origin(hint)
        if origin is Union:  # Optional[X] is the only Union the model tree uses
            if raw is None:
                return None
            return self._value(_optional_arg(hint), raw, path)
        if origin in (list, tuple):
            _expect(isinstance(raw, list), path)
            items = [self._value(get_args(hint)[0], item, f"{path}[{index}]")
                     for index, item in enumerate(raw)]
            return items if origin is list else tuple(items)
        if origin is dict:
            _expect(isinstance(raw, dict), path)
            return {str(key): self._value(get_args(hint)[1], item, path)
                    for key, item in raw.items()}
        if isinstance(hint, type) and dataclasses.is_dataclass(hint):
            return self.read(hint, raw, path)
        if isinstance(hint, type) and issubclass(hint, Enum):
            _expect(isinstance(raw, str), path)  # every enumeration of the tree is textual
            try:
                return hint(raw)
            except ValueError:
                # the value as the document wrote it; never the name of a Python class
                raise ReanalysisError("rean.err.not_enum", where=path,
                                      value=json.dumps(raw, ensure_ascii=False)) from None
        if hint is bytes:
            _expect(isinstance(raw, str), path)
            try:
                return bytes.fromhex(raw)
            except ValueError:
                raise ReanalysisError("rean.err.not_hex", where=path) from None
        _expect(_is_a(hint, raw), path)
        return raw


#: The fields that hold a date as seconds since 1970, by (dataclass, field): a value no
#: calendar can print (before year 1, after 9999) is a document somebody edited, refused
#: here instead of reaching ``time.gmtime`` in a report and ending in a traceback (R19-03).
_TIMESTAMP_FIELDS = frozenset({("CertificateInfo", "not_before"),
                               ("CertificateInfo", "not_after")})
_FIRST_DATE, _LAST_DATE = -62135596800, 253402300799  # 0001-01-01, 9999-12-31 23:59:59 UTC


def _check_timestamp(value: Any, path: str) -> None:
    if value is not None and not _FIRST_DATE <= value <= _LAST_DATE:
        raise ReanalysisError("rean.err.timestamp", where=path, value=value)


#: What a JSON value must be to fill a plain field of each type (``bool`` is not a number).
_FITS: Dict[Any, Callable[[Any], bool]] = {
    bool: lambda raw: isinstance(raw, bool),
    int: lambda raw: isinstance(raw, int) and not isinstance(raw, bool),
    float: lambda raw: isinstance(raw, (int, float)) and not isinstance(raw, bool),
    str: lambda raw: isinstance(raw, str),
}


def _is_a(hint: Any, raw: Any) -> bool:
    """Whether a JSON value fits a plain field of type ``hint`` (every plain type the model
    tree stores is in :data:`_FITS`; a new one fails here, in the tests, not silently)."""
    return _FITS[hint](raw)


def _expect(condition: bool, path: str) -> None:
    if not condition:
        raise ReanalysisError("err.file.expected", where=path)


def _optional_arg(hint: Any) -> Any:
    """The type inside an ``Optional[...]``."""
    return next(arg for arg in get_args(hint) if arg is not type(None))


_HINTS: Dict[type, Dict[str, Any]] = {}


def _hints(cls: type) -> Dict[str, Any]:
    """``cls``'s resolved annotations, cached (the model tree is walked per endpoint)."""
    if cls not in _HINTS:
        _HINTS[cls] = _get_type_hints(cls)
    return _HINTS[cls]


#: A missing path that belongs to one endpoint rather than to the domain around it.
_ENDPOINT_PATH = re.compile(r"^endpoints\[(\d+)\]\.(.+)$")

#: A list index inside a path, dropped before a path is matched against the check table:
#: which element of a list lacked a field does not change which check the field feeds.
_INDEX = re.compile(r"\[\d+\]")


def _split_missing(missing: Sequence[str]) -> Tuple[List[str], Dict[int, List[str]]]:
    """The absent paths of a target, split into the domain's own and each endpoint's."""
    domain: List[str] = []
    per_endpoint: Dict[int, List[str]] = {}
    for path in missing:
        match = _ENDPOINT_PATH.match(path)
        if match is None:
            domain.append(path)
        else:
            per_endpoint.setdefault(int(match.group(1)), []).append(match.group(2))
    return domain, per_endpoint


def _observed(raw: Any) -> Any:
    """A stored target with the values the engine recorded, where the report said them in
    words (rules 54 and 56): every ``error``, at any depth, from its ``error_detail`` (and the
    domain's ``dkim_error`` from its ``dkim_error_detail``, a finding's ``items`` from its
    ``items_detail``); a
    chain's ``signature_note`` from its ``signature_note_id`` (also the ids of the previous
    version). A document of an older version has neither and is read as it is."""
    from .reporting.common import CHAIN_NOTES_BY_ID

    def restored(node: Any) -> Any:
        if isinstance(node, list):
            return [restored(value) for value in node]
        if not isinstance(node, dict):
            return node
        node = {key: restored(value) for key, value in node.items()}
        if isinstance(node.get("error_detail"), str):
            node["error"] = node["error_detail"]
        if isinstance(node.get("dkim_error_detail"), str):
            node["dkim_error"] = node["dkim_error_detail"]
        if isinstance(node.get("items_detail"), list):
            node["items"] = node["items_detail"]
        note = CHAIN_NOTES_BY_ID.get(str(node.get("signature_note_id", "")))
        if note:
            node["signature_note"] = note
        return node

    return restored(raw)


def _read_target(raw: Dict[str, Any], index: int) -> Tuple[MailTargetResult, List[str],
                                                           Dict[int, List[str]]]:
    """One stored target result, with the paths the document did not carry.

    The endpoints are read inside the target (they are part of it), then their gaps are
    separated out, because a gap is declared against the service it belongs to and not
    against the domain as a whole.
    """
    reader = _Reader()
    try:
        result: MailTargetResult = reader.read(MailTargetResult, _observed(raw))
    except ReanalysisError as exc:
        raise exc.within(f"results[{index}]") from exc
    domain_gaps, endpoint_gaps = _split_missing(reader.missing)
    return result, domain_gaps, endpoint_gaps


# --------------------------------------------------------------------------- #
# Which judgements this engine can remake, and which it cannot
# --------------------------------------------------------------------------- #

#: The algorithm classes :func:`assessment._classify` actually builds, and so the ones whose
#: ``<class>-weak`` / ``<class>-insecure`` findings the engine can raise. ``compression`` is
#: an algorithm class of the model but is judged as a handshake feature, not a class, so it
#: never produces one of these.
_CLASSIFIED_CLASSES = tuple(key for key in ALGORITHM_CLASSES if key != "compression")

#: The findings :func:`assessment.assess` raises from an endpoint's stored observations, so
#: a reanalysis raises them itself and must drop the recorded copies (today's policy may
#: no longer agree with them). Everything else recorded on an endpoint -- the crafted active
#: probes' own finding, anything a plugin added -- is carried forward untouched, with its
#: check declared unjudged. ``test_reanalysis`` reads the finding ids out of
#: ``assessment.py`` and fails if one is missing here, so the set cannot drift silently.
ENGINE_ENDPOINT_FINDINGS = frozenset(
    {f"{key}-{category.value}" for key in _CLASSIFIED_CLASSES
     for category in (Category.WEAK, Category.INSECURE)}
    # The certificate is one entry graded by its defects, never "unknown" as a whole.
    | {f"{key}-unknown" for key in _CLASSIFIED_CLASSES if key != "certificate"}
    | {
        "DANE-TLS-UNAVAILABLE", "NO-STARTTLS", "STARTTLS-BROKEN",
        "CAA-NOT-DNSSEC", "CAA-FORBIDS-WILDCARD", "CAA-FORBIDS-ISSUANCE",
        "OCSP-STAPLE-INVALID", "OCSP-MUST-STAPLE-VIOLATED",
        "TLS-INSECURE-RENEGOTIATION", "TLS-NO-EXTENDED-MASTER-SECRET",
        "TLS-NO-ENCRYPT-THEN-MAC", "TLS-NO-FALLBACK-SCSV", "TLS-NO-DOWNGRADE-SENTINEL",
        "TLS-NO-CIPHER-PREFERENCE", "TLS-GREASE-INTOLERANT", "TLS-COMPRESSION",
        "TLS-0RTT-ENABLED", "SMTP-AUTH-CLEARTEXT", "IMAP-CLEARTEXT-LOGIN",
        "POP3-CLEARTEXT-LOGIN", "MANAGESIEVE-CLEARTEXT-AUTH", "WEAK-SASL-MECHANISM",
        "CERT-INCOMPLETE-CHAIN", "CERT-OTHER-CHAINS", "signature-sha1-on-request",
        "CERT-EXPIRING-SOON", "CERT-OTHER-EXPIRING-SOON", "CERT-WEAK-INTERMEDIATE",
        "CERT-RSA-EXPONENT",
        "CERT-UNREADABLE", "CERT-REVOKED", "CERT-REVOCATION-UNKNOWN",
        "CERT-BAD-SIGNATURE",
        "CERT-INTERMEDIATE-NO-KEYCERTSIGN",
        "CERT-PATH-LENGTH-EXCEEDED", "DANE-MISMATCH", "DANE-NOT-DNSSEC",
        "DANE-TLSA-PKIX-USAGE", "DANE-TLSA-FULL-MATCH", "SSLV2-EXPORT-CIPHERS",
        "SCAN-INCOMPLETE", "DANE-UNVERIFIED", "DANE-LOOKUP-FAILED", "CAA-LOOKUP-FAILED",
    }
)

#: The domain-level findings this engine raises again from the stored policy and MX records
#: (:func:`policy_findings.assess_policies`, plus the two pure checks in
#: :mod:`domain_findings`). Every other recorded domain finding came from a live lookup that
#: cannot be repeated offline, so it is carried forward and its check declared.
ENGINE_DOMAIN_FINDINGS = frozenset({
    "SPF-MISSING", "SPF-MULTIPLE", "SPF-PASS-ALL", "SPF-NEUTRAL", "SPF-SOFTFAIL",
    "SPF-LOOKUPS", "SPF-PTR", "SPF-INCLUDE-BROKEN", "SPF-PERMERROR", "DNS-LOOKUP-FAILED",
    "DKIM-SHORT-KEY",
    "DMARC-MISSING", "DMARC-MULTIPLE", "DMARC-INVALID", "DMARC-NONE", "DMARC-PARTIAL",
    "DMARC-SUBDOMAIN-UNPROTECTED", "DMARC-NO-RUA", "DMARC-RUA-INVALID",
    "DKIM-NONE", "DKIM-INVALID", "DKIM-REVOKED", "DKIM-WEAK", "DKIM-TESTING",
    "DKIM-WEAK-HASH",
    "MTASTS-MISSING", "MTASTS-MULTIPLE", "MTASTS-UNREACHABLE", "MTASTS-INVALID",
    "MTASTS-NOT-ENFORCE", "MTASTS-SHORT-MAXAGE", "MTASTS-MX-MISMATCH",
    "TLSRPT-MISSING", "TLSRPT-MULTIPLE", "TLSRPT-NO-RUA", "TLSRPT-RUA-INVALID",
    "BIMI-INEFFECTIVE", "BIMI-NO-VMC", "BIMI-INSECURE-URL",
    "MX-NULL", "MX-IP-LITERAL",
})

#: The checks a domain target always loses on reanalysis: each needs a live lookup (reverse
#: DNS, the DNSSEC chain, the client-provisioning endpoints, the MTA-STS policy's own
#: certificate, the external DMARC report authorisation) whose answer no report records.
_DOMAIN_UNJUDGED = ("dnssec-zone", "dns-live-lookups", "client-provisioning",
                    "mtasts-policy-certificate")

#: The checks a service always loses: the crafted probes (Heartbleed, ROBOT, Logjam, open
#: relay, STARTTLS injection, revocation fetch) send traffic, and the certification path was
#: built at scan time against that day's trust store -- the chain itself is not in the report,
#: so the recorded trust is carried, not remade.
_ENDPOINT_UNJUDGED = ("active-probes", "certification-path")

#: The check the run as a whole loses: plugins are not run here, so whatever they contributed
#: is carried forward and nothing new is looked for.
_REPORT_UNJUDGED = ("plugins",)

#: An absent observation, by the path it would have lived at, mapped to the check it feeds.
#: A prefix matches everything under it (``certificate`` covers ``certificate.trust``), and a
#: path with no entry is declared under its own name -- nothing absent is ever skipped.
_CHECK_FOR_PATH: Dict[str, str] = {
    "banner": "service-banner",
    "capabilities": "service-capabilities",
    "auth_mechanisms": "service-capabilities",
    "tls_auth_mechanisms": "service-capabilities",
    "tls_auth_unread": "service-capabilities",
    "probes_not_tested": "scan-completeness",
    "reachable": "reachability",
    "error": "reachability",
    "starttls_advertised": "starttls",
    "starttls_accepted": "starttls",
    "protocols": "tls-offer",
    "cipher_suites": "tls-offer",
    "groups": "tls-offer",
    "post_quantum": "tls-offer",
    "signature_algorithms": "tls-offer",
    "implicit_tls": "tls-offer",
    "features": "tls-hardening",
    "certificate": "certificate",
    "other_certificates": "certificate-key-families",
    "active_probes": "active-probes",
    "tls12_signature_choice": "signature-sha1-preference",
    "tls12_sha1_preferred_over": "signature-sha1-preference",
    "other_certificate_chains": "certificate-key-families",
    # the fields a report of an older version does not carry, named for what they judge
    "certificate.certificates.key_usages": "certificate-key-usage",
    "certificate.certificates.ip_sans": "certificate-ip-names",
    "certificate.certificates.rsa_exponent": "certificate-rsa-exponent",
    # Every AIA/CDP URL and the extensions the parser skipped: what completing the chain and
    # fetching revocation use, the certification path a reanalysis does not redo.
    "certificate.certificates.ocsp_urls": "certification-path",
    "certificate.certificates.ca_issuers_urls": "certification-path",
    "certificate.certificates.unreadable_extensions": "certification-path",
    "certificate.intermediate_revocations": "certification-path",
    "certificate.certificates.crl_points": "certification-path",
    "certificate.skipped_urls": "certification-path",
    "certificate.aia_unanswered": "certification-path",
    "dane": "dane",
    "dane.dnssec_validated": "dane-authentication",
    "dane_downgrade": "dane-downgrade",
    "tlsa_absent": "dane-downgrade",
    "caa": "caa",
    "caa.dnssec_validated": "caa-authentication",
    "sslv2_export_ciphers": "sslv2",
    "incomplete": "scan-completeness",
    "unmeasured": "scan-completeness",
    "unmeasured_causes": "scan-completeness",
    "mx_records": "mx-records",
    "mx_lookup_failed": "mx-records",
    "policies": "domain-policy",
    "policies.spf": "spf",
    "policies.dmarc": "dmarc",
    "policies.dkim": "dkim",
    "policies.dkim_error": "dkim",
    "policies.mtasts": "mtasts",
    "policies.mtasts.authentication_note": "mtasts-policy-certificate",
    "policies.tlsrpt": "tlsrpt",
    "policies.bimi": "bimi",
}

#: Fields a reanalysis overwrites anyway, so their absence costs nothing: they are this
#: engine's own output, not an observation.
_DERIVED_FIELDS = frozenset({
    "grade", "verdict", "strength", "score", "classes", "findings", "vulnerabilities",
    "compliance", "recommendations", "dns_records", "target",
})


def _check_for(path: str) -> Optional[str]:
    """The check an absent observation belongs to, or ``None`` when it is derived anyway."""
    plain = _INDEX.sub("", path)
    if plain.split(".", 1)[0] in _DERIVED_FIELDS:
        return None
    parts = plain.split(".")
    for cut in range(len(parts), 0, -1):
        candidate = ".".join(parts[:cut])
        if candidate in _CHECK_FOR_PATH:
            return _CHECK_FOR_PATH[candidate]
    return path


def _gap_checks(
    gaps: Sequence[str], scope: str, t: Translator, *, many: bool,
) -> List[UnjudgedCheck]:
    """One declaration per check whose observation the document does not carry.

    ``many`` says whether the run read more than one stored report, so the reason names them
    in the plural or the singular -- two strings rather than one with a "(s)" in it.
    """
    seen: List[str] = []
    for path in gaps:
        check = _check_for(path)
        if check is not None and check not in seen:
            seen.append(check)
    reason = t(f"rep.re.why.missing_observation_{'many' if many else 'one'}")
    return [UnjudgedCheck(check=check, scope=scope, reason=reason) for check in seen]


def _fixed_checks(checks: Sequence[str], scope: str, t: Translator) -> List[UnjudgedCheck]:
    """The declarations for the checks that are always lost offline, whatever the document."""
    return [
        UnjudgedCheck(check=check, scope=scope, reason=t(f"rep.re.why.{check}"))
        for check in checks
    ]


# --------------------------------------------------------------------------- #
# Re-judging
# --------------------------------------------------------------------------- #


# --------------------------------------------------------------------------- #
# Carrying a finding over: in the reader's language, or marked as a quotation
# --------------------------------------------------------------------------- #


def _carry_over(finding: Finding, t: Translator) -> Finding:
    """One carried finding, said in the reader's language when this tool has words for it.

    A carried finding was not raised here: it was copied out of the stored report, where it
    was written in whatever language that run used. That is no reason for it to read as a
    foreign sentence in the middle of a translated report -- the catalogue knows
    ``MX-POINTS-TO-CNAME`` in both languages, and quoting it in English would be a gap
    wearing the clothes of honesty.

    An identifier the catalogue does **not** know (a third-party plugin's) has no
    translation to reach for, so it is quoted instead -- marked as a quotation from the
    original scan, and wrapped in the same guillemets the reports already use for words that
    are somebody else's, so a reader can see it is a citation and not a language leak.
    """
    if remediation.catalogued(finding.id):
        said = remediation.restate(t, finding.id, {
            "title": finding.title,
            "description": finding.description,
            "remediation": finding.remediation,
        })
        finding.title = said["title"]
        finding.description = said["description"]
        finding.remediation = said["remediation"]
        finding.items = _carry_over_items(finding.id, finding.items, t)
        return finding
    finding.title = t("rep.re.quoted_title", text=finding.title)
    finding.description = _quote(finding.description, t)
    finding.remediation = _quote(finding.remediation, t)
    return finding


def _carry_over_vulnerability(match: VulnerabilityMatch, t: Translator) -> VulnerabilityMatch:
    """The same for a vulnerability an active probe confirmed (its ``name`` is its title)."""
    if remediation.catalogued(match.id):
        said = remediation.restate(t, match.id, {
            "title": match.name,
            "description": match.description,
            "remediation": match.remediation,
        })
        match.name = said["title"]
        match.description = said["description"]
        match.remediation = said["remediation"]
        match.evidence = _carry_over_items(match.id, match.evidence, t)
        return match
    match.name = t("rep.re.quoted_title", text=match.name)
    match.description = _quote(match.description, t)
    match.remediation = _quote(match.remediation, t)
    return match


def _carry_over_items(finding_id: str, items: Sequence[str], t: Translator) -> List[str]:
    """The evidence of a carried finding in the reader's language: the engine catalogue's own
    phrase, or -- for a builtin plugin's finding -- the phrase the plugin runner translates.
    Anything neither knows is data (a host, an algorithm, a fingerprint) and stays put. A
    lookup that got no answer is said as the scan says it (R20-06): its engine's words are what
    the document keeps (``items_detail``), and its reasons are the tool's own."""
    if finding_id in domain_findings.LOOKUP_FAILED_FINDINGS:
        return [domain_findings.reason_text(item, t) for item in items]
    return runner.translate_evidence(
        finding_id, remediation.restate_items(t, finding_id, items), t)


def _quote(text: str, t: Translator) -> str:
    """Somebody else's words, marked as a quotation; empty text stays empty."""
    return t("rep.re.quoted_text", text=text) if text else text


def _reanalyse_endpoint(
    endpoint: EndpointResult, policy: Policy, profiles: Sequence[compliance.Profile],
    t: Translator,
) -> None:
    """Re-judge one stored service in place, keeping only what was observed.

    Everything the engine derives is cleared first, so nothing of the old verdict survives
    by accident, and the findings it would raise itself are dropped from the recorded set --
    today's policy gets to disagree with them. What stays is what this engine cannot raise:
    a finding an active probe confirmed, one a plugin added, and the vulnerabilities that no
    policy detection tree can match (the probe-confirmed ones), which are observations of a
    live server and not a judgement to be remade.
    """
    passive = {entry["id"] for entry in policy.vulnerabilities()}
    endpoint.findings = [
        _carry_over(finding, t) for finding in endpoint.findings
        if finding.id not in ENGINE_ENDPOINT_FINDINGS
    ]
    endpoint.vulnerabilities = [
        _carry_over_vulnerability(match, t)
        for match in endpoint.vulnerabilities if match.id not in passive
    ]
    endpoint.classes = []
    endpoint.compliance = []
    endpoint.recommendations = []
    endpoint.grade = ""
    endpoint.score = None
    endpoint.strength = None
    assessment.assess(endpoint, policy, t)
    # A service that could not be scanned is judged against no standard: there is nothing
    # to judge, and it is said once, as unreachable (its error), not once per standard.
    endpoint.compliance = [
        compliance.evaluate_profile(endpoint, profile, t)
        for profile in profiles if profile.kind != "mail-conformance"
    ] if endpoint.reachable else []


def _reanalyse_target(
    result: MailTargetResult, policy: Policy, profiles: Sequence[compliance.Profile],
    t: Translator,
) -> None:
    """Re-judge one stored target in place: every service, then the domain's own layer."""
    for endpoint in result.endpoints:
        _reanalyse_endpoint(endpoint, policy, profiles, t)
    carried = [
        _carry_over(finding, t) for finding in result.findings
        if finding.id not in ENGINE_DOMAIN_FINDINGS
    ]
    findings = []
    if result.policies is not None:
        findings += policy_findings.assess_policies(
            result.policies, t, accepts_mail=not domain_findings.is_null_mx(result.mx_records))
    if result.target.discover_mx:
        findings += domain_findings._mx_findings(result.mx_records, t)
        findings += domain_findings._mtasts_mx_findings(result.policies, result.mx_records, t)
    findings += carried
    findings.sort(key=lambda finding: severity_rank(finding.severity))
    result.findings = findings
    # A domain-level standard is judged where the target was scanned: on its policy layer,
    # or -- on a bare host:port, where it does not apply -- as not assessed, with why (rules
    # 26 and 32). A target of which nothing was scanned is judged against nothing.
    result.compliance = [
        compliance.evaluate_domain_profile(result, profile, t)
        for profile in profiles if profile.kind == "mail-conformance"
    ] if not policy_findings.target_not_scanned(result) else []
    result.dns_records = policy_findings.build_dns_records(result, t)
    result.verdict = assessment.target_verdict(result)


def _unjudged_for(
    result: MailTargetResult, domain_gaps: Sequence[str], endpoint_gaps: Dict[int, List[str]],
    t: Translator, *, many: bool, active: Optional[bool] = None,
) -> List[UnjudgedCheck]:
    """Every judgement this target's reanalysis could not make, in report order."""
    scope = result.target.host
    unjudged: List[UnjudgedCheck] = []
    if result.target.discover_mx:
        unjudged += _fixed_checks(_DOMAIN_UNJUDGED, scope, t)
    unjudged += _gap_checks(domain_gaps, scope, t, many=many)
    for index, endpoint in enumerate(result.endpoints):
        where = f"{endpoint.host}:{endpoint.port}"
        fixed = _fixed_checks(_ENDPOINT_UNJUDGED, where, t)
        if active is False:
            # The source says the crafted probes were never run: nothing of theirs was
            # confirmed, so nothing is "carried over" either (R3-05).
            fixed = [UnjudgedCheck(check=check.check, scope=where,
                                   reason=t("rep.re.why.active-probes-not-run"))
                     if check.check == "active-probes" else check for check in fixed]
        unjudged += fixed
        unjudged += _gap_checks(endpoint_gaps.get(index, []), where, t, many=many)
    return unjudged


def _agreed(values: Sequence[Optional[bool]]) -> Optional[bool]:
    """The one value every source records, or ``None`` (not recorded, or sources disagree)."""
    distinct = set(values)
    return distinct.pop() if len(distinct) == 1 else None


def _recorded_flag(document: Dict[str, Any], key: str) -> Optional[bool]:
    """A run-wide flag a stored report carries (``active_probes``, ``trust_evaluated``):
    ``True``/``False`` as written, ``None`` when absent or not a boolean."""
    value = document.get(key)
    return value if isinstance(value, bool) else None


def reanalyse(
    paths: Sequence[Path], *, language: str = DEFAULT_LANGUAGE, config: Optional[Path] = None,
    profiles: Sequence[compliance.Profile] = (), t: Optional[Translator] = None,
) -> MailScanReport:
    """Re-judge every stored report in ``paths`` with today's policy, offline.

    ``language`` only builds the default translator; when ``t`` is given, its language is the
    run's, for the message catalogue and the policy's own prose alike.

    ``config`` loads a policy other than the bundled one (``--config``) and ``profiles`` are
    the conformance profiles to measure against (``--profile``) -- the same knobs a scan
    takes, because the point is to answer "would this pass today" in exactly the terms a
    scan would answer it.

    The result is an ordinary report in every respect but one: it carries
    :attr:`~.models.MailScanReport.reanalysed_from`, which names each source and the date its
    observations were taken, and lists every check that could not be re-judged. Its
    ``scanned_at`` is the source's, never today's.
    """
    translator = t if t is not None else Translator(language, MESSAGES)
    # The policy carries prose of its own (each vulnerability's name, description and fix,
    # which the reports and the remediation plan print), and it is loaded per language. Take
    # that language from the translator actually in hand, never from the `language` argument
    # alongside it: a caller that passes only `t` would otherwise get Spanish findings and an
    # English vulnerability catalogue in the same report.
    policy = Policy.load(path=config, language=translator.language)
    provenance = ReanalysisProvenance(reanalysed_at=now_iso())
    provenance.unjudged.extend(_fixed_checks(_REPORT_UNJUDGED, "", translator))
    results: List[MailTargetResult] = []
    actives: List[Optional[bool]] = []
    trusts: List[Optional[bool]] = []
    for path in paths:
        document, declared, targets = read_report(path, policy, profiles=profiles,
                                                  t=translator)
        provenance.sources.append(ReanalysedSource(
            path=str(path), scanned_at=str(document.get("scanned_at") or ""),
            schema_version=declared,
        ))
        # Whether the crafted probes ran and the chain was judged against a trust store are
        # facts of the scan, not of today's judgement: kept from the source, so every format
        # still says what was not checked (R3-05).
        active = _recorded_flag(document, "active_probes")
        actives.append(active)
        trusts.append(_recorded_flag(document, "trust_evaluated"))
        for result, domain_gaps, endpoint_gaps in targets:
            provenance.unjudged.extend(
                _unjudged_for(result, domain_gaps, endpoint_gaps, translator,
                              many=len(paths) > 1, active=active))
            results.append(result)
    for check, values in (("active-probes-sources-differ", actives),
                          ("trust-sources-differ", trusts)):
        if len(set(values)) > 1:
            provenance.unjudged.extend(_fixed_checks((check,), "", translator))
    stamps = {source.scanned_at for source in provenance.sources}
    return MailScanReport(
        results=results,
        summary=scanner.summarise(results),
        profiles_evaluated=[profile.id for profile in profiles],
        # One source dates the report; several that disagree date nothing, and the banner
        # lists each source's own date instead of averaging them into a date nobody observed.
        scanned_at=stamps.pop() if len(stamps) == 1 else "",
        reanalysed_from=provenance, policy=policy.identity(),
        active_probes=_agreed(actives), trust_evaluated=_agreed(trusts),
    )


def rejudge(
    report: MailScanReport, policy: Policy, profiles: Sequence[compliance.Profile] = (),
    t: Optional[Translator] = None,
) -> MailScanReport:
    """The same report judged again under ``policy`` and ``t``, in memory, contacting nothing.

    What the web front end uses to show a finished scan in the other language: the policy
    carries the language of its prose and ``t`` that of everything else, so judging the same
    observations again gives every title, explanation and recommendation in that language --
    the report it would have produced had it been asked for in the first place. Each result
    goes through the same serialisation a saved report does, so nothing the original holds is
    shared or changed; what this engine cannot raise itself (an active probe's confirmation, a
    plugin's finding) is carried over in the new language, as :func:`reanalyse` does.

    Unlike :func:`reanalyse` there is no provenance block: nothing was read from a file, and
    the scan's own date, command line and duration still describe it.
    """
    translator = t if t is not None else Translator(DEFAULT_LANGUAGE, MESSAGES)
    results: List[MailTargetResult] = []
    for index, original in enumerate(report.results):
        result, _domain_gaps, _endpoint_gaps = _read_target(to_jsonable(original), index)
        _reanalyse_target(result, policy, profiles, translator)
        results.append(result)
    return dataclasses.replace(
        report, results=results, summary=scanner.summarise(results), policy=policy.identity(),
    )
