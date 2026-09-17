"""Measuring a mail service against published TLS profiles.

A profile is a document somebody else maintains -- Mozilla's server-side TLS, NIST
SP 800-52, PCI DSS, BSI TR-02102-2, the national baselines -- so each lives in its own
JSON file under ``data/profiles/`` and is evaluated, never compiled in. A profile says
which protocol versions it permits, which cipher-suite shapes it forbids or which exact
suites it authorises, which key-exchange groups and signature algorithms it allows, how
strong a certificate key (and the effective security strength) must be, and whether the
server must staple OCSP. These are properties of the TLS transport, so a mail service
(SMTP/IMAP/POP3 over STARTTLS or implicit TLS) is judged by exactly the same rules as
any other TLS endpoint; the profiles are the crypto standards, not web- or mail-specific
ones. Evaluation reports every requirement the service failed, and says *not assessed*
rather than *pass* when the scan could not see enough to judge -- an unrun check that
reads as conformance is worse than no check at all.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .models import (
    ComplianceResult,
    ComplianceStatus,
    ComplianceViolation,
    EndpointResult,
    MailTargetResult,
)
from .tls.constants import cipher_suite_tags


class ComplianceError(Exception):
    """A profile file could not be read or parsed."""


@dataclass
class Profile:
    """One published rule set, loaded from a profile file."""

    id: str
    name: str
    authority: str = ""
    kind: str = "algorithm-strength"
    """``algorithm-strength`` (the default: check what the server offers against the
    document's rules) or ``policy-conformance`` (check what the server offers against
    this tool's own policy categories -- for a standard that names no algorithms)."""
    edition: str = ""
    edition_id: str = ""
    """The short name the edition answers to: ``--profile <id>@<edition_id>``. It
    is the file the edition lives in (without ``.json``) and nothing else."""
    current: bool = True
    """Whether this is the edition in force, which a bare ``--profile <id>`` gets."""
    reference: str = ""
    url: str = ""
    summary: str = ""
    notes: str = ""
    allowed_protocols: Optional[List[str]] = None
    disallowed_protocols: List[str] = field(default_factory=list)
    disallowed_cipher_tags: List[str] = field(default_factory=list)
    allowed_cipher_suites: Optional[List[str]] = None
    """An allowlist of exact IANA cipher-suite names. A document that publishes a table
    of authorised suites (BSI Table 3/13, CNSA, FIPS) is encoded here rather than by
    shape-tag, because a tag cannot tell AES from ChaCha20."""
    allowed_groups: Optional[List[str]] = None
    disallowed_groups: List[str] = field(default_factory=list)
    allowed_signature_algorithms: Optional[List[str]] = None
    disallowed_signature_algorithms: List[str] = field(default_factory=list)
    min_rsa_bits: Optional[int] = None
    min_ec_bits: Optional[int] = None
    disallow_sha1_certificate: bool = False
    min_security_strength: Optional[int] = None
    """The minimum effective security strength in bits the service must reach, read from
    ``endpoint.strength`` (NIST SP 800-57 Part 1). ``None`` when the document states no
    single figure (ANSSI publishes none on purpose)."""
    require_ocsp_stapling: bool = False
    forbidden_local_categories: List[str] = field(default_factory=list)
    """For a ``policy-conformance`` profile: the local-policy categories (``weak``,
    ``insecure``) that any offered algorithm falling into is a non-conformance."""

    # --- Mail-authentication requirements (only for a ``mail-conformance`` profile) ---
    # These name what the domain must publish, not what a single service offers, so they are
    # judged once per domain by :func:`evaluate_domain_profile` (against the DNS policy layer
    # and the transport of the mail exchangers), never by :func:`evaluate_profile`.
    require_spf: bool = False
    """An SPF record must be published (RFC 7208)."""
    require_spf_reject: bool = False
    """The SPF record must end in ``-all`` (hard fail), not a softfail/neutral/pass-all."""
    require_dkim: bool = False
    """A DKIM key must be found under the probed selectors (best-effort discovery)."""
    require_dmarc: bool = False
    """A DMARC record must be published (RFC 7489)."""
    min_dmarc_policy: Optional[str] = None
    """The weakest acceptable DMARC ``p=``: ``quarantine`` or ``reject`` (``none`` fails it)."""
    require_dane: bool = False
    """At least one mail exchanger must publish a DNSSEC-authenticated TLSA record (RFC 7672)."""
    require_mta_sts: bool = False
    """An MTA-STS policy in ``enforce`` mode must be published (RFC 8461)."""
    require_tls_rpt: bool = False
    """A TLS-RPT record must be published (RFC 8460)."""
    require_starttls: bool = False
    """Every reachable mail exchanger must offer STARTTLS or implicit TLS (RFC 3207)."""
    require_tls_signaling: bool = False
    """At least one of DANE or enforced MTA-STS must be published -- the "signal TLS usage"
    requirement that accepts either mechanism (NIST SP 800-177 5.3), unlike ``require_dane``."""
    require_dnssec: bool = False
    """The domain's zone must be DNSSEC-signed (the root of trust for DANE)."""


def default_profiles_directory() -> Path:
    return Path(__file__).resolve().parent / "data" / "profiles"


def _profile_from(
    data: dict, profile_id: str, edition_id: str = "", current: bool = True
) -> Profile:
    protocols = data.get("protocols", {})
    cipher_tags = data.get("cipher_tags", {})
    cipher_suites = data.get("cipher_suites", {})
    groups = data.get("groups", {})
    signatures = data.get("signature_algorithms", {})
    certificate = data.get("certificate", {})
    ocsp = data.get("ocsp_stapling", {})
    mail = data.get("mail_authentication", {})
    return Profile(
        id=profile_id,
        name=data["name"],
        authority=data.get("authority", ""),
        kind=data.get("kind", "algorithm-strength"),
        edition=data.get("edition", ""),
        edition_id=edition_id,
        current=current,
        reference=data.get("reference", ""),
        url=data.get("url", ""),
        summary=data.get("summary", ""),
        notes=data.get("notes", ""),
        allowed_protocols=protocols.get("allow"),
        disallowed_protocols=list(protocols.get("disallow", [])),
        disallowed_cipher_tags=list(cipher_tags.get("disallow", [])),
        allowed_cipher_suites=cipher_suites.get("allow"),
        allowed_groups=groups.get("allow"),
        disallowed_groups=list(groups.get("disallow", [])),
        allowed_signature_algorithms=signatures.get("allow"),
        disallowed_signature_algorithms=list(signatures.get("disallow", [])),
        min_rsa_bits=certificate.get("min_rsa_bits"),
        min_ec_bits=certificate.get("min_ec_bits"),
        disallow_sha1_certificate=bool(certificate.get("disallow_sha1", False)),
        min_security_strength=data.get("minimum_security_strength"),
        require_ocsp_stapling=bool(ocsp.get("require", False)),
        forbidden_local_categories=list(data.get("forbid_local_categories", [])),
        require_spf=bool(mail.get("require_spf", False)),
        require_spf_reject=bool(mail.get("require_spf_reject", False)),
        require_dkim=bool(mail.get("require_dkim", False)),
        require_dmarc=bool(mail.get("require_dmarc", False)),
        min_dmarc_policy=mail.get("min_dmarc_policy"),
        require_dane=bool(mail.get("require_dane", False)),
        require_mta_sts=bool(mail.get("require_mta_sts", False)),
        require_tls_rpt=bool(mail.get("require_tls_rpt", False)),
        require_starttls=bool(mail.get("require_starttls", False)),
        require_tls_signaling=bool(mail.get("require_tls_signaling", False)),
        require_dnssec=bool(mail.get("require_dnssec", False)),
    )


_EDITION_NAME = re.compile(r"^[a-z0-9][a-z0-9.-]*$")


def _load_profile_directory(location: Path) -> Tuple[Dict[str, Profile], Dict[str, Profile]]:
    """One directory per profile, one file per edition.

    A standard is a document someone else revises on their own calendar, so an
    edition is a file that can be added and asked for by name -- ``id@edition`` --
    rather than a paragraph edited in place. Returns the edition in force per id,
    and every edition keyed ``id@edition``.
    """
    current_by_id: Dict[str, Profile] = {}
    all_editions: Dict[str, Profile] = {}
    for folder in sorted(p for p in location.iterdir() if p.is_dir()):
        profile_id = folder.name
        editions: Dict[str, Profile] = {}
        for path in sorted(folder.glob("*.json")):
            edition_id = path.stem
            if not _EDITION_NAME.match(edition_id):
                raise ComplianceError(
                    f"profiles/{profile_id}/{path.name}: an edition is named by its "
                    "file, so use lower-case letters, digits, dots and dashes"
                )
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                raise ComplianceError(f"cannot read profile {path}: {exc}") from exc
            editions[edition_id] = _profile_from(
                data, profile_id, edition_id=edition_id, current=bool(data.get("current", False))
            )
        if not editions:
            continue
        _mark_edition_in_force(profile_id, editions)
        for edition_id, profile in editions.items():
            all_editions[f"{profile_id}@{edition_id}"] = profile
            if profile.current:
                current_by_id[profile_id] = profile
    return current_by_id, all_editions


def _mark_edition_in_force(profile_id: str, editions: Dict[str, Profile]) -> None:
    """Which edition a bare ``--profile <id>`` means. With one there is nothing to
    decide; with more than one the file has to say, because which edition is in
    force is exactly what a compliance tool must not guess."""
    if len(editions) == 1:
        only = next(iter(editions))
        editions[only] = replace(editions[only], current=True)
        return
    declared = [edition_id for edition_id, profile in editions.items() if profile.current]
    if len(declared) != 1:
        which = "none" if not declared else "several (" + ", ".join(sorted(declared)) + ")"
        raise ComplianceError(
            f"profiles/{profile_id} has {len(editions)} editions and {which} declare "
            '"current": true; exactly one must be in force'
        )


def load_profiles(directory: Optional[Path] = None) -> Dict[str, Profile]:
    """The edition in force of every profile, keyed by profile id."""
    location = directory or default_profiles_directory()
    return _load_profile_directory(location)[0]


def load_profile_editions(directory: Optional[Path] = None) -> Dict[str, Profile]:
    """Every edition of every profile, keyed ``id@edition`` -- for ``--profile id@edition``."""
    location = directory or default_profiles_directory()
    return _load_profile_directory(location)[1]


def _protocol_violations(
    supported: List[str], profile: Profile, violations: List[ComplianceViolation]
) -> None:
    for protocol_id in supported:
        if profile.allowed_protocols is not None and protocol_id not in profile.allowed_protocols:
            violations.append(
                ComplianceViolation("protocol", protocol_id, "not in the permitted set")
            )
        elif protocol_id in profile.disallowed_protocols:
            violations.append(ComplianceViolation("protocol", protocol_id, "explicitly disallowed"))


def _cipher_violations(
    endpoint: EndpointResult,
    profile: Profile,
    violations: List[ComplianceViolation],
    unverified: List[str],
) -> None:
    allow = profile.allowed_cipher_suites
    for suite in endpoint.cipher_suites:
        offending = sorted(
            tag for tag in cipher_suite_tags(suite.name) if tag in profile.disallowed_cipher_tags
        )
        if offending:
            violations.append(
                ComplianceViolation("cipher", suite.name, f"disallowed: {', '.join(offending)}")
            )
        elif allow is not None and suite.name not in allow:
            violations.append(
                ComplianceViolation("cipher", suite.name, "not in the authorised set")
            )
    if allow is not None and not endpoint.cipher_suites:
        unverified.append("requires specific cipher suites and none were observed")


def _group_violations(
    endpoint: EndpointResult,
    profile: Profile,
    violations: List[ComplianceViolation],
    unverified: List[str],
) -> None:
    allow = profile.allowed_groups
    for group in endpoint.groups:
        if allow is not None and group.name not in allow:
            violations.append(
                ComplianceViolation("group", group.name, "not in the permitted set")
            )
        elif group.name in profile.disallowed_groups:
            violations.append(ComplianceViolation("group", group.name, "explicitly disallowed"))
    if allow is not None and not endpoint.groups:
        unverified.append("requires specific key-exchange groups and none were observed")


def _signature_violations(
    endpoint: EndpointResult,
    profile: Profile,
    violations: List[ComplianceViolation],
    unverified: List[str],
) -> None:
    allow = profile.allowed_signature_algorithms
    for name in endpoint.signature_algorithms:
        if allow is not None and name not in allow:
            violations.append(
                ComplianceViolation("signature", name, "not in the permitted set")
            )
        elif name in profile.disallowed_signature_algorithms:
            violations.append(ComplianceViolation("signature", name, "explicitly disallowed"))
    if allow is not None and not endpoint.signature_algorithms:
        unverified.append("requires specific signature algorithms and none were observed")


def _certificate_violations(
    endpoint: EndpointResult,
    profile: Profile,
    violations: List[ComplianceViolation],
    unverified: List[str],
) -> None:
    requires_certificate = bool(
        profile.min_rsa_bits or profile.min_ec_bits or profile.disallow_sha1_certificate
    )
    chain = endpoint.certificate
    if chain is None or chain.leaf is None:
        # A certificate requirement that was never measured is not met -- it is skipped; passing it
        # silently is how a scanner certifies a service it never understood (see evaluate_profile).
        if requires_certificate:
            unverified.append(
                "requires certificate properties and no leaf certificate was captured"
            )
        return
    leaf = chain.leaf
    if profile.min_rsa_bits and leaf.key_type == "RSA":
        if leaf.key_bits is None:
            unverified.append(
                f"requires an RSA certificate key of at least {profile.min_rsa_bits} bits and its "
                "size could not be established"
            )
        elif leaf.key_bits < profile.min_rsa_bits:
            violations.append(
                ComplianceViolation("certificate", f"RSA {leaf.key_bits}-bit",
                                    f"below the required {profile.min_rsa_bits} bits")
            )
    if profile.min_ec_bits and leaf.key_type == "EC":
        if leaf.key_bits is None:
            unverified.append(
                f"requires an EC certificate key of at least {profile.min_ec_bits} bits and its "
                "size could not be established"
            )
        elif leaf.key_bits < profile.min_ec_bits:
            violations.append(
                ComplianceViolation("certificate", f"EC {leaf.key_bits}-bit",
                                    f"below the required {profile.min_ec_bits} bits")
            )
    if profile.disallow_sha1_certificate:
        if not leaf.signature_algorithm:
            unverified.append(
                "forbids SHA-1 certificate signatures and the signature algorithm could not be "
                "established"
            )
        elif "sha1" in leaf.signature_algorithm.lower():
            violations.append(
                ComplianceViolation("certificate", leaf.signature_algorithm, "SHA-1 signature")
            )


def _strength_violation(
    endpoint: EndpointResult,
    profile: Profile,
    violations: List[ComplianceViolation],
    unverified: List[str],
) -> None:
    minimum = profile.min_security_strength
    if minimum is None:
        return
    strength = endpoint.strength
    if strength is None or strength.effective_bits is None:
        unverified.append(
            f"requires at least {minimum}-bit security strength and it could not be established"
        )
        return
    if strength.effective_bits < minimum:
        violations.append(
            ComplianceViolation(
                "strength",
                f"{strength.effective_bits}-bit effective security strength",
                f"below the required {minimum} bits",
            )
        )


def _ocsp_violation(
    endpoint: EndpointResult,
    profile: Profile,
    violations: List[ComplianceViolation],
    unverified: List[str],
) -> None:
    if not profile.require_ocsp_stapling:
        return
    features = endpoint.features
    if features is None or features.ocsp_stapling is None:
        unverified.append("requires OCSP stapling and it could not be determined")
    elif not features.ocsp_stapling:
        violations.append(
            ComplianceViolation(
                "certificate", "OCSP stapling", "the server did not staple an OCSP response"
            )
        )


def _local_policy_violations(
    endpoint: EndpointResult,
    profile: Profile,
    violations: List[ComplianceViolation],
    unverified: List[str],
) -> None:
    if not endpoint.classes:
        unverified.append("measures against the local policy and nothing was assessed")
        return
    forbidden = set(profile.forbidden_local_categories)
    for class_assessment in endpoint.classes:
        for algorithm in class_assessment.algorithms:
            if algorithm.category.value in forbidden:
                violations.append(
                    ComplianceViolation(
                        class_assessment.key, algorithm.name,
                        f"classified {algorithm.category.value} by the local policy",
                    )
                )


def evaluate_profile(endpoint: EndpointResult, profile: Profile) -> ComplianceResult:
    """Evaluate one mail service against one profile."""
    outcome = ComplianceResult(
        profile_id=profile.id,
        name=profile.name,
        authority=profile.authority,
        reference=profile.reference,
        edition=profile.edition,
        url=profile.url,
        summary=profile.summary,
        notes=profile.notes,
        kind=profile.kind,
    )

    supported = [protocol.id for protocol in endpoint.protocols if protocol.supported]
    if not supported:
        outcome.status = ComplianceStatus.NOT_ASSESSED
        outcome.unverified = ["no protocol versions were negotiated"]
        return outcome

    violations: List[ComplianceViolation] = []
    unverified: List[str] = []

    if profile.kind == "policy-conformance":
        _local_policy_violations(endpoint, profile, violations, unverified)
    else:
        _protocol_violations(supported, profile, violations)
        _cipher_violations(endpoint, profile, violations, unverified)
        _group_violations(endpoint, profile, violations, unverified)
        _signature_violations(endpoint, profile, violations, unverified)
        _certificate_violations(endpoint, profile, violations, unverified)
        _strength_violation(endpoint, profile, violations, unverified)
        _ocsp_violation(endpoint, profile, violations, unverified)

    outcome.violations = violations
    outcome.unverified = unverified
    # A violation is proof and settles the question. Without one, a profile is a pass
    # only when every requirement it makes was actually testable: a check the scan could
    # not run has not been met, it has been skipped, and reporting the two the same way
    # is how a scanner certifies a service it never understood.
    if violations:
        outcome.status = ComplianceStatus.FAIL
    elif unverified:
        outcome.status = ComplianceStatus.NOT_ASSESSED
    else:
        outcome.status = ComplianceStatus.PASS
    return outcome


_DMARC_RANK = {"none": 0, "quarantine": 1, "reject": 2}


def _dmarc_meets(policy: str, pct: Optional[int], minimum: str) -> bool:
    """Whether a DMARC ``p=`` is at least as strict as ``minimum`` (none < quarantine < reject).

    A ``pct`` below 100 down-ranks the effective policy one level (RFC 7489 6.6.4: the enforcing
    action is applied to only that share of failing mail, the rest getting the next-lower action),
    so ``p=reject; pct=0`` meets at most ``quarantine`` and ``p=quarantine; pct=0`` meets nothing.
    """
    rank = _DMARC_RANK.get(policy, 0)
    if pct is not None and pct < 100:
        rank = max(0, rank - 1)
    return rank >= _DMARC_RANK.get(minimum, 0)


def _has_authenticated_dane(endpoints: List[EndpointResult]) -> bool:
    """Whether any mail exchanger publishes a DNSSEC-authenticated TLSA record (RFC 7672)."""
    return any(
        endpoint.dane is not None and endpoint.dane.records
        and endpoint.dane.dnssec_validated is True
        for endpoint in endpoints
    )


def _mtasts_authentically_enforced(result: MailTargetResult) -> bool:
    """Whether the domain publishes an MTA-STS policy in enforce mode that actually protects mail.

    RFC 8461 3.3: a sender discards a policy whose HTTPS certificate does not validate for the
    policy host, so an ``enforce`` policy flagged ``MTASTS-POLICY-CERT-INVALID`` protects nothing
    and does not meet a require-MTA-STS requirement -- otherwise the verdict would contradict its
    own HIGH finding and certify as met a policy real senders would reject.
    """
    mtasts = result.policies.mtasts if result.policies is not None else None
    if mtasts is None or not mtasts.present or not mtasts.valid or mtasts.mode != "enforce":
        return False
    return not any(finding.id == "MTASTS-POLICY-CERT-INVALID" for finding in result.findings)


def _all_offer_tls(endpoints: List[EndpointResult]) -> bool:
    """Whether every *reachable* exchanger offers STARTTLS or is implicit TLS (never cleartext)."""
    reachable = [endpoint for endpoint in endpoints if endpoint.reachable]
    return bool(reachable) and all(
        endpoint.implicit_tls or endpoint.starttls_accepted for endpoint in reachable
    )


def _result_metadata(profile: Profile) -> ComplianceResult:
    """A ComplianceResult carrying just the profile's identity, before it is judged."""
    return ComplianceResult(
        profile_id=profile.id, name=profile.name, authority=profile.authority,
        reference=profile.reference, edition=profile.edition, url=profile.url,
        summary=profile.summary, notes=profile.notes, kind=profile.kind,
    )


def evaluate_domain_profile(result: MailTargetResult, profile: Profile) -> ComplianceResult:
    """Evaluate a domain's mail-authentication posture against a ``mail-conformance`` profile.

    Unlike :func:`evaluate_profile` (one service's TLS/crypto), this reads the domain's
    published policy layer (SPF, DKIM, DMARC, MTA-STS, TLS-RPT) and its exchangers' transport
    (STARTTLS, DANE) and DNSSEC. Judged once per domain. A pinned ``host:port`` scan has no
    policy layer, so it is NOT_ASSESSED rather than failed.
    """
    outcome = _result_metadata(profile)
    policies = result.policies
    if policies is None:
        outcome.status = ComplianceStatus.NOT_ASSESSED
        outcome.unverified = ["not a domain scan: there is no mail policy layer to assess"]
        return outcome

    violations: List[ComplianceViolation] = []
    spf = policies.spf
    if profile.require_spf and (spf is None or not spf.present):
        violations.append(
            ComplianceViolation("SPF", "no record", "an SPF record must be published"))
    if profile.require_spf_reject and (spf is None or spf.all_qualifier != "-"):
        qualifier = f"{spf.all_qualifier or '(none)'}all" if spf is not None else "no record"
        violations.append(
            ComplianceViolation("SPF", qualifier, "SPF must end in -all (hard fail)"))
    if profile.require_dkim and not policies.dkim:
        violations.append(
            ComplianceViolation("DKIM", "none found", "a DKIM key must be published"))
    dmarc = policies.dmarc
    dmarc_valid = dmarc is not None and dmarc.present and dmarc.policy in _DMARC_RANK
    if profile.require_dmarc and not dmarc_valid:
        violations.append(ComplianceViolation(
            "DMARC", "no valid record",
            "a valid DMARC record (p=none/quarantine/reject) must be published"))
    if profile.min_dmarc_policy is not None:
        policy = dmarc.policy if (dmarc is not None and dmarc_valid) else "none"
        pct = dmarc.pct if (dmarc is not None and dmarc_valid) else None
        if not _dmarc_meets(policy or "none", pct, profile.min_dmarc_policy):
            subject = f"p={policy or 'none'}" + (
                f"; pct={pct}" if pct is not None and pct < 100 else "")
            violations.append(ComplianceViolation(
                "DMARC", subject,
                f"DMARC policy must be at least {profile.min_dmarc_policy}"))
    if profile.require_mta_sts and not _mtasts_authentically_enforced(result):
        violations.append(ComplianceViolation(
            "MTA-STS", "not enforced", "an MTA-STS policy in enforce mode must be published"))
    tlsrpt = policies.tlsrpt
    if profile.require_tls_rpt and (tlsrpt is None or not tlsrpt.present):
        violations.append(
            ComplianceViolation("TLS-RPT", "no record", "a TLS-RPT record must be published"))
    if profile.require_dane and not _has_authenticated_dane(result.endpoints):
        violations.append(ComplianceViolation(
            "DANE", "none", "a mail exchanger must publish an authenticated TLSA record"))
    if profile.require_starttls and not _all_offer_tls(result.endpoints):
        violations.append(ComplianceViolation(
            "STARTTLS", "missing",
            "every reachable mail exchanger must offer STARTTLS or implicit TLS"))
    if profile.require_tls_signaling and not (
            _has_authenticated_dane(result.endpoints) or _mtasts_authentically_enforced(result)):
        violations.append(ComplianceViolation(
            "TLS-signaling", "none", "DANE or enforced MTA-STS must be published"))
    if profile.require_dnssec and any(
            finding.id in ("DNSSEC-UNSIGNED", "DNSSEC-BROKEN") for finding in result.findings):
        violations.append(ComplianceViolation(
            "DNSSEC", "unsigned", "the domain's zone must be DNSSEC-signed"))

    outcome.violations = violations
    outcome.status = ComplianceStatus.FAIL if violations else ComplianceStatus.PASS
    return outcome
