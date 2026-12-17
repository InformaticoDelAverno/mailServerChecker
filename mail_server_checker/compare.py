"""Comparing a scan against an earlier JSON report.

A report says how a mail service is today. What an operator usually needs to know
is what *changed* -- what appeared since the last audit, what was fixed, and what
got worse in silence after a package update or a DNS edit nobody announced. This
reads a JSON report as the baseline and reports the movement, keyed on identifiers
rather than on text so a finding that reappears is not mistaken for a new one.

Mail has two layers, so it compares two things: each **service** (a host on a
port -- its grade, findings, vulnerabilities, offered algorithms and certificate)
and each **domain**'s published policy (the SPF/DKIM/DMARC/MTA-STS/TLS-RPT
findings), which belong to the domain, not to any one exchanger.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from .domain_findings import LOOKUP_FAILED_FINDINGS
from .errors import TranslatableError, expected, file_reason, load_json
from .i18n import DEFAULT_LANGUAGE, Translator
from .messages import MESSAGES
from .models import INVALID_TARGET, MailScanReport
from .policy import Policy, default_policy_path
from .reporting.common import finding_name, finding_titles
from .targets import host_problem
from .vulnerabilities import ACTIVE_PROBE_VULNERABILITIES, active_text

_DEFAULT = Translator(DEFAULT_LANGUAGE, MESSAGES)


def _class_name(t: Translator, key: str) -> str:
    """An algorithm class in the reader's language (``cipher`` -> "suites de cifrado"), or
    the key itself when the catalogue has no name for it."""
    label = t(f"rep.cls.{key}")
    return key if label == f"rep.cls.{key}" else label

_GRADE_ORDER = ["A+", "A", "B", "C", "D", "E", "F"]


class CompareError(TranslatableError):
    """A baseline report could not be read, or is not a report: ``cmp.err.unreadable`` with
    the ``path`` and the ``reason`` (itself a refusal, said in the reader's language): why the
    file could not be read, ``err.file.not_report`` for a document that is not a report, or
    ``err.file.expected`` for a field that holds a value of a kind it never holds."""


def _rank(grade: Any) -> int:
    """A grade's position, worst for anything ungraded (empty, unknown)."""
    return _GRADE_ORDER.index(grade) if grade in _GRADE_ORDER else len(_GRADE_ORDER)


@dataclass
class _Service:
    grade: Any = None
    findings: Set[str] = field(default_factory=set)
    vulnerabilities: Set[str] = field(default_factory=set)
    algorithms: Dict[str, Set[str]] = field(default_factory=dict)
    """Offered algorithms per class (cipher, protocol, group, signature ...)."""
    certificate: str = ""
    """The leaf certificate's SHA-256 fingerprint, or '' when there is none."""
    incomplete: bool = False
    """Part of the service was not measured: its grade is a ceiling, and what it does not
    show may simply not have been looked at."""
    unmeasured: Set[str] = field(default_factory=set)
    """What the scan did not measure, from one source for every comparison: the service's own
    cuts (``protocols``, ``ciphers``, ``revocation``...), plus what the run left out --
    ``active`` when the active probes were not run, ``trust`` when no chain was validated
    (``--no-trust`` or no store), ``domain`` when a lookup of the domain's policies got no
    answer. A side that did not measure something says nothing of it: neither "resolved" nor
    "new"."""
    run_unmeasured: Set[str] = field(default_factory=set)
    """The part of :attr:`unmeasured` the run left out (``active``, ``trust``): a grade is not
    comparable when one side did and the other did not apply what they cap."""


@dataclass
class Comparison:
    """The differences between a scan and its baseline."""

    changes: List[str] = field(default_factory=list)
    regressed: bool = False


def load_baseline(path: Path) -> Dict[str, Any]:
    """Read a JSON report, accepting either the wrapped or the bare form.

    A file that cannot be read says why in the reader's language (:func:`errors.file_reason`);
    one that reads but is not shaped as a report -- a list, a number, an object with no
    ``results`` -- is said to be that, never with the error Python raises on the first field it
    looks for."""
    try:
        data = load_json(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError) as exc:
        # ValueError: JSON decoding, a file that is not UTF-8, a number too long to read;
        # RecursionError: nesting
        raise CompareError("cmp.err.unreadable", path=path, reason=file_reason(exc)) from exc
    report = data.get("report", data) if isinstance(data, dict) else data
    if not isinstance(report, dict) or "results" not in report:
        # ``{"a": 1}`` is no report of this tool either, whatever it was meant to be (R21-04)
        raise CompareError("cmp.err.unreadable", path=path,
                           reason=TranslatableError("err.file.not_report"))
    try:
        _check_shape(report)
    except TranslatableError as exc:
        raise CompareError("cmp.err.unreadable", path=path, reason=exc) from exc
    return report


def _shaped(value: Any, kind: type, where: str) -> Any:
    """``value`` when it is a ``kind``; otherwise a refusal naming the field (never the
    ``AttributeError`` the first lookup in it would raise)."""
    if not isinstance(value, kind):
        raise expected(where)
    return value


def _objects(value: Any, where: str) -> List[Dict[str, Any]]:
    """A list of objects (``null`` or absent reads as none), checked element by element."""
    items: List[Any] = _shaped(value if value is not None else [], list, where)
    return [_shaped(item, dict, f"{where}[{index}]") for index, item in enumerate(items)]


def _check_ids(value: Any, where: str) -> None:
    """Findings or vulnerabilities: objects, each with a textual ``id`` -- and, where the
    report names them, a textual ``title`` and ``name``: both are printed (R22-mail-04)."""
    for index, item in enumerate(_objects(value, where)):
        _shaped(item.get("id"), str, f"{where}[{index}].id")
        for key in ("title", "name"):
            if item.get(key) is not None:
                _shaped(item[key], str, f"{where}[{index}].{key}")


def _is_port(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _check_port(value: Any, where: str) -> None:
    """A TCP port: a whole number (else the common refusal of a field), in 1-65535."""
    if not _is_port(value):
        raise expected(where)
    if not 1 <= value <= 65535:
        raise TranslatableError("err.file.port", where=where)


def _check_target(result: Dict[str, Any]) -> None:
    """A result's ``target`` as this tool writes it: an object with a textual ``raw`` and a
    ``host`` that names a machine, a ``discover_mx`` flag and a list of ``ports``. Anything
    else is no target of this tool, said so -- the same words for ``--compare`` and
    ``--reanalyse``, which reads every report through here first (R22-mail-01). The host is
    checked as a target's is on the command line (R23-mail-09), except in the result of a
    target that was refused there: it keeps the specification as it was given."""
    target: Any = result.get("target")

    def text(value: Any) -> bool:
        return isinstance(value, str)

    shaped = (
        isinstance(target, dict)
        and text(target.get("raw"))
        and text(target.get("host")) and bool(target["host"])
        and isinstance(target.get("discover_mx"), bool)
        and isinstance(target.get("ports"), list)
        and all(_is_port(port) for port in target["ports"])
        and all(target.get(key) is None or text(target[key]) for key in ("label", "source"))
    )
    if not shaped or (not _refused(result) and host_problem(target["host"]) is not None):
        raise TranslatableError("err.file.not_report")


def _refused(result: Dict[str, Any]) -> bool:
    """Whether ``result`` is that of a target the command line could not understand, whose
    error the engine writes in English (``error_detail`` when the report's language is
    another)."""
    error = result.get("error_detail") or result.get("error")
    return isinstance(error, str) and error.startswith(f"{INVALID_TARGET}: ")


def _check_shape(report: Dict[str, Any]) -> None:
    """Every field the comparison reads holds the kind of value a report of this tool writes
    there (R20-02): a list of objects where one goes, text where an id or a grade goes. A field
    of a result is named as ``--reanalyse`` names it: ``results[0].endpoints[1].grade``. A
    result that is not an object, or whose target is not one this tool writes, makes the whole
    document no report of this tool (R22-mail-01)."""
    if report.get("scanned_at") is not None:
        # printed as the date of the scan: text, never ``True`` (R22-mail-04)
        _shaped(report["scanned_at"], str, "scanned_at")
    results = report.get("results")
    results = [] if results is None else results
    if not isinstance(results, list) or not all(isinstance(item, dict) for item in results):
        raise TranslatableError("err.file.not_report")
    for index, result in enumerate(results):
        at = f"results[{index}]."
        _check_target(result)
        for position, port in enumerate(result["target"]["ports"]):
            _check_port(port, f"{at}target.ports[{position}]")
        _check_ids(result.get("findings"), f"{at}findings")
        for position, endpoint in enumerate(_objects(result.get("endpoints"), f"{at}endpoints")):
            here = f"{at}endpoints[{position}]"
            # a service is named by them: absent, they would read "None:None" (R21)
            for key in ("host", "port"):
                if key not in endpoint:
                    raise TranslatableError("err.file.required", where=f"{here}.{key}")
            _shaped(endpoint["host"], str, f"{here}.host")
            _check_port(endpoint["port"], f"{here}.port")
            _shaped(endpoint.get("grade") or "", str, f"{here}.grade")
            _check_ids(endpoint.get("findings"), f"{here}.findings")
            _check_ids(endpoint.get("vulnerabilities"), f"{here}.vulnerabilities")
            unmeasured = _shaped(endpoint.get("unmeasured") or [], list, f"{here}.unmeasured")
            for item, gap in enumerate(unmeasured):
                _shaped(gap, str, f"{here}.unmeasured[{item}]")
            for number, cls in enumerate(_objects(endpoint.get("classes"), f"{here}.classes")):
                _shaped(cls.get("key", ""), str, f"{here}.classes[{number}].key")
                for item, alg in enumerate(_objects(cls.get("algorithms"),
                                                    f"{here}.classes[{number}].algorithms")):
                    _shaped(alg.get("name", ""), str,
                            f"{here}.classes[{number}].algorithms[{item}].name")
            certificate = _shaped(endpoint.get("certificate") or {}, dict,
                                  f"{here}.certificate")
            for item, entry in enumerate(_objects(certificate.get("certificates"),
                                                  f"{here}.certificate.certificates")):
                _shaped(entry.get("fingerprint_sha256", ""), str,
                        f"{here}.certificate.certificates[{item}].fingerprint_sha256")


def _run_gaps(active: Any, trust: Any) -> Set[str]:
    """What a whole run left out: the active probes not run, trust not evaluated. A report
    that does not say (an older one, ``None``) is not assumed to have left anything out."""
    return {name for name, flag in (("active", active), ("trust", trust)) if flag is False}


def _domain_gaps(finding_ids: Set[str]) -> Set[str]:
    """``{"domain"}`` when a lookup of the domain's policies got no answer."""
    return {"domain"} if finding_ids & set(LOOKUP_FAILED_FINDINGS) else set()


def _current(report: MailScanReport) -> Tuple[Dict[str, _Service], Dict[str, Set[str]]]:
    services: Dict[str, _Service] = {}
    domains: Dict[str, Set[str]] = {}
    run = _run_gaps(report.active_probes, report.trust_evaluated)
    for result in report.results:
        policy = {finding.id for finding in result.findings}
        if result.target.discover_mx:
            domains[result.target.host] = policy
        for endpoint in result.endpoints:
            leaf = endpoint.certificate.leaf if endpoint.certificate is not None else None
            services[f"{endpoint.host}:{endpoint.port}"] = _Service(
                # Normalise an ungraded endpoint's "" to None to match the baseline side
                # (_baseline uses `... or None`); otherwise "" vs None reads as a phantom change.
                grade=endpoint.grade or None,
                findings={finding.id for finding in endpoint.findings},
                vulnerabilities={item.id for item in endpoint.vulnerabilities},
                algorithms={
                    cls.key: {alg.name for alg in cls.algorithms} for cls in endpoint.classes
                },
                certificate=leaf.fingerprint_sha256 if leaf is not None else "",
                incomplete=endpoint.incomplete,
                unmeasured=set(endpoint.unmeasured) | run | _domain_gaps(policy),
                run_unmeasured=set(run),
            )
    return services, domains


def _baseline(baseline: Dict[str, Any]) -> Tuple[Dict[str, _Service], Dict[str, Set[str]]]:
    services: Dict[str, _Service] = {}
    domains: Dict[str, Set[str]] = {}
    run = _run_gaps(baseline.get("active_probes"), baseline.get("trust_evaluated"))
    for result in baseline.get("results") or []:
        target = result.get("target") or {}
        domain = target.get("host")
        policy = {f["id"] for f in result.get("findings") or []}
        if target.get("discover_mx") and isinstance(domain, str):
            domains[domain] = policy
        for endpoint in result.get("endpoints") or []:
            certificates = (endpoint.get("certificate") or {}).get("certificates") or []
            services[f"{endpoint.get('host')}:{endpoint.get('port')}"] = _Service(
                grade=endpoint.get("grade") or None,
                findings={f["id"] for f in endpoint.get("findings") or []},
                vulnerabilities={item["id"] for item in endpoint.get("vulnerabilities") or []},
                algorithms={
                    cls.get("key", ""): {alg.get("name", "") for alg in cls.get("algorithms") or []}
                    for cls in endpoint.get("classes") or []
                },
                certificate=certificates[0].get("fingerprint_sha256", "") if certificates else "",
                incomplete=endpoint.get("incomplete") is True,
                unmeasured={str(item) for item in endpoint.get("unmeasured") or []}
                | run | _domain_gaps(policy),
                run_unmeasured=set(run),
            )
    return services, domains


def _baseline_titles(baseline: Dict[str, Any]) -> Dict[str, str]:
    """Each finding id of the baseline with the title its first instance carries: the name of
    a finding only the baseline holds whose catalogue title has a slot (a plugin's own)."""
    titles: Dict[str, str] = {}
    for result in baseline.get("results") or []:
        places = [result, *(result.get("endpoints") or [])]
        for place in places:
            for finding in place.get("findings") or []:
                titles.setdefault(finding["id"], str(finding.get("title") or finding["id"]))
    return titles


def vulnerability_titles(
    current: MailScanReport, baseline: Dict[str, Any], t: Translator,
) -> Dict[str, str]:
    """Each vulnerability id as a person reads it, in ``t``'s language: the name this build's
    catalogue gives it (the bundled policy, the active probes, the builtin plugins) first;
    for one the build does not know (a ``--config`` policy's own, a third-party plugin's),
    the name the current scan carries, then the baseline's."""
    catalogue = {entry["id"]: str(entry["name"]) for entry in
                 Policy.load(path=default_policy_path(), language=t.language).vulnerabilities()}
    catalogue.update({vuln_id: active_text(t, vuln_id, "title")
                      for vuln_id in ACTIVE_PROBE_VULNERABILITIES})
    catalogue.update({key.split(".")[1]: t(key) for key in MESSAGES
                      if key.startswith("plg.") and key.endswith(".name")})
    scanned = {match.id: match.name for result in current.results
               for endpoint in result.endpoints for match in endpoint.vulnerabilities}
    recorded = {vuln["id"]: str(vuln.get("name") or vuln["id"])
                for result in baseline.get("results") or []
                for endpoint in result.get("endpoints") or []
                for vuln in endpoint.get("vulnerabilities") or []}
    return {**recorded, **scanned, **catalogue}


def vulnerability_name(t: Translator, vuln_id: str, titles: Dict[str, str]) -> str:
    """A vulnerability named for a person: its title with the id after it, or the id alone
    when nothing names it."""
    title = titles.get(vuln_id) or vuln_id
    return (t("cmp.vulnerability_id", id=vuln_id) if title == vuln_id
            else t("cmp.vulnerability_name", title=title, id=vuln_id))


def _partial(service: _Service, other: _Service) -> bool:
    """Whether the service's grade is only a ceiling against ``other``: part of it was cut,
    or the run left out what the other one applied (the active probes, trust), whose
    findings would cap the grade."""
    return service.incomplete or bool(service.run_unmeasured - other.run_unmeasured)


def _shown(service: _Service, other: _Service) -> str:
    """A service's grade as the report prints it: a ceiling (``≤A+``) for a partial scan."""
    grade = service.grade or "-"
    return f"≤{grade}" if _partial(service, other) and service.grade else grade


def _best(service: _Service) -> int:
    """The best rank the service may have: its grade (a partial scan's is a ceiling)."""
    return _rank(service.grade)


def _worst(service: _Service, other: _Service) -> int:
    """The worst rank the service may have: its grade, or anything below a partial scan's."""
    return len(_GRADE_ORDER) if _partial(service, other) else _rank(service.grade)


#: The measurement each class of algorithms, and the findings named after it, come from.
_CLASS_MEASUREMENT = {"protocol": {"protocols"}, "cipher": {"ciphers"}, "group": {"groups"},
                      "signature": {"signatures"}, "certificate": {"certificate", "trust"},
                      "cert": {"certificate", "trust"}, "dane": {"dane"}, "caa": {"caa"}}

#: Findings and vulnerabilities whose own measurement is not their name's prefix.
_MEASURED_BY = {
    "CERT-REVOKED": {"certificate", "revocation", "active"},
    "CERT-REVOCATION-UNKNOWN": {"certificate", "revocation", "active"},
    "STARTTLS-STRIPPABLE": {"domain", "dane"},
}


def _measurements(identifier: str) -> Optional[Set[str]]:
    """What ``identifier`` (a class key, a finding or a vulnerability id) needs measured to
    show, or ``None`` when that is not known -- then it may be any check that was cut."""
    if identifier in _MEASURED_BY:
        return _MEASURED_BY[identifier]
    if identifier in ACTIVE_PROBE_VULNERABILITIES:
        return {"active"}
    head = identifier.split("-", 1)[0].lower()
    return _CLASS_MEASUREMENT.get(head)


def _unseen(side: _Service, identifier: str) -> bool:
    """Whether ``side`` could not have shown ``identifier``: it did not measure what that
    needs. Then a change about it is not comparable -- neither "new" nor "resolved". A side
    that is partial without saying what it cut (an older report) may have missed anything;
    one whose measurement is not known is unseen by any partial side."""
    cuts = side.unmeasured - side.run_unmeasured - {"domain"}  # the service's own
    if side.incomplete and not cuts:
        return True
    needs = _measurements(identifier)
    if needs is None:
        return side.incomplete
    return bool(needs & side.unmeasured)


def _gone_unseen(here: _Service, identifier: str) -> bool:
    """Whether what the baseline had and this scan does not show was simply not looked at:
    anything, on a partial scan (a cut probe can hide more than its own class, R3-03), or what
    this run left out (the active probes, trust, the domain lookups)."""
    return here.incomplete or _unseen(here, identifier)


def _compare_service(
    key: str, here: _Service, there: _Service, out: Comparison, t: Translator,
    titles: Optional[Dict[str, str]] = None, vulns: Optional[Dict[str, str]] = None,
) -> None:
    titles = titles or {}
    vulns = vulns or {}
    if (here.grade != there.grade or _partial(here, there) != _partial(there, here)):
        # A partial scan's grade is a ceiling: the service may be anything below it. A move is
        # only stated when it holds whatever the unmeasured part is (R3-03): a regression when
        # even the best the current scan allows is worse than the worst the baseline allows,
        # an improvement the other way round; anything else is not comparable.
        before, after = _shown(there, here), _shown(here, there)
        if _best(here) > _worst(there, here):
            out.regressed = True
            out.changes.append(t("cmp.grade_regressed", service=key, before=before, after=after))
        elif _worst(here, there) < _best(there):
            out.changes.append(t("cmp.grade_improved", service=key, before=before, after=after))
        elif before != after:
            out.changes.append(t("cmp.grade_not_comparable", service=key, before=before,
                                 after=after))

    # What one side did not measure, it says nothing of: what the baseline had and this scan
    # did not look at is "not seen", not "resolved"; what shows now and the baseline did not
    # look at is "not comparable", not "new" (one source, :attr:`_Service.unmeasured`).
    for new in sorted(here.findings - there.findings):
        if _unseen(there, new):
            out.changes.append(t("cmp.finding_not_comparable", service=key,
                                 title=finding_name(t, new, titles)))
            continue
        out.changes.append(t("cmp.finding_new", service=key, title=finding_name(t, new, titles)))
        out.regressed = True
    for resolved in sorted(there.findings - here.findings):
        gone = "cmp.finding_unseen" if _gone_unseen(here, resolved) else "cmp.finding_resolved"
        out.changes.append(t(gone, service=key, title=finding_name(t, resolved, titles)))
    for new in sorted(here.vulnerabilities - there.vulnerabilities):
        if _unseen(there, new):
            out.changes.append(t("cmp.vulnerability_not_comparable", service=key,
                                 name=vulnerability_name(t, new, vulns)))
            continue
        out.changes.append(t("cmp.vulnerability_new", service=key,
                             name=vulnerability_name(t, new, vulns)))
        out.regressed = True
    for resolved in sorted(there.vulnerabilities - here.vulnerabilities):
        gone = ("cmp.vulnerability_unseen" if _gone_unseen(here, resolved)
                else "cmp.vulnerability_resolved")
        out.changes.append(t(gone, service=key, name=vulnerability_name(t, resolved, vulns)))

    for class_key in sorted(set(here.algorithms) | set(there.algorithms)):
        old = there.algorithms.get(class_key, set())
        new_offered = here.algorithms.get(class_key, set())
        kind = _class_name(t, class_key)
        now = ("cmp.offers_not_comparable" if _unseen(there, class_key)
               else "cmp.offers_now")
        for name in sorted(new_offered - old):
            out.changes.append(t(now, service=key, kind=kind, name=name))
        gone = ("cmp.offers_unseen" if _gone_unseen(here, class_key)
                else "cmp.offers_no_longer")
        for name in sorted(old - new_offered):
            out.changes.append(t(gone, service=key, kind=kind, name=name))

    # A leaf certificate that changed is worth a line -- on a service nobody reissued,
    # a new fingerprint is a reason to stop and find out why -- but not a regression itself.
    if here.certificate and there.certificate and here.certificate != there.certificate:
        out.changes.append(t("cmp.certificate_changed", service=key,
                             before=there.certificate, after=here.certificate))


def _report_new_service(
    key: str, here: _Service, out: Comparison, t: Translator,
    titles: Optional[Dict[str, str]] = None, vulns: Optional[Dict[str, str]] = None,
) -> None:
    """List a newly-appearing service's findings and vulnerabilities (they are invisible
    otherwise), and treat a new service that is itself failing (grade F) as a regression: a
    config change that exposes a new insecure mail exchanger worsens the domain's posture and
    must gate ``--fail-on-regression`` -- topology growth that stays graded is not a regression."""
    for finding in sorted(here.findings):
        out.changes.append(t("cmp.finding_new", service=key,
                             title=finding_name(t, finding, titles or {})))
    for vuln in sorted(here.vulnerabilities):
        out.changes.append(t("cmp.vulnerability_new", service=key,
                             name=vulnerability_name(t, vuln, vulns or {})))
    if here.grade == "F":
        out.regressed = True


def compare(
    current: MailScanReport, baseline: Dict[str, Any], t: Optional[Translator] = None,
) -> Comparison:
    """Report every change from ``baseline`` to ``current``, in ``t``'s language."""
    t = t or _DEFAULT
    now_services, now_domains = _current(current)
    old_services, old_domains = _baseline(baseline)
    out = Comparison()
    # each finding by its title (rule: a person reads the title, the id is the machine's
    # key): this scan's first, then the baseline's for what only it holds
    titles = finding_titles(current)
    for title_id, title in _baseline_titles(baseline).items():
        titles.setdefault(title_id, title)
    vulns = vulnerability_titles(current, baseline, t)

    for key in sorted(set(now_services) | set(old_services)):
        here = now_services.get(key)
        there = old_services.get(key)
        if there is None:
            assert here is not None  # key is in the union of both, so not both can be None
            out.changes.append(t("cmp.service_new", service=key))
            _report_new_service(key, here, out, t, titles, vulns)
        elif here is None:
            out.changes.append(t("cmp.service_gone", service=key))
        else:
            _compare_service(key, here, there, out, t, titles, vulns)

    for domain in sorted(set(now_domains) | set(old_domains)):
        # Domain policy findings (SPF/DKIM/DMARC/MTA-STS/TLS-RPT) are domain-level, not carried by
        # any endpoint, so a domain scanned in only one run must still be diffed here: against an
        # empty set, so a newly-appearing domain's policy problems are reported and gate CI (and a
        # gone domain's are listed resolved), instead of falling through every change and gate.
        here_f = now_domains.get(domain, set())
        there_f = old_domains.get(domain, set())
        # A domain whose scan could not look something up (a lookup-failed finding) may simply
        # not have seen it: what the baseline had is not "resolved" (R4-06 of mail-BC), and
        # what shows now against such a baseline is not "new" (R5-03).
        before_partial = bool(_domain_gaps(there_f))
        for new in sorted(here_f - there_f):
            if before_partial and new not in LOOKUP_FAILED_FINDINGS:
                out.changes.append(t("cmp.policy_finding_not_comparable", domain=domain,
                                     title=finding_name(t, new, titles)))
                continue
            out.changes.append(t("cmp.policy_finding_new", domain=domain,
                                 title=finding_name(t, new, titles)))
            out.regressed = True
        partial = bool(_domain_gaps(here_f))
        gone = "cmp.policy_finding_unseen" if partial else "cmp.policy_finding_resolved"
        for resolved in sorted(there_f - here_f):
            out.changes.append(t(gone, domain=domain, title=finding_name(t, resolved, titles)))

    return out
