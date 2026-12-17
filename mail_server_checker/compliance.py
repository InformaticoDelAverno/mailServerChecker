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

from . import mtasts as mtasts_module
from . import policy_findings
from . import spf as spf_module
from .assessment import DHE_INVALID
from .i18n import DEFAULT_LANGUAGE, Translator
from .messages import MESSAGES
from .models import (
    ComplianceResult,
    ComplianceStatus,
    ComplianceViolation,
    DaneInfo,
    DomainPolicies,
    EndpointResult,
    MailTargetResult,
    PostQuantumStatus,
    SpfPolicy,
    protocol_name,
)
from .tls.constants import cipher_suite_tags

#: English, for an evaluation asked for without a translator (the tests, a library caller).
_EN = Translator(DEFAULT_LANGUAGE, MESSAGES)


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
    """The edition as neutral data (ids, revisions and ISO dates): the same in every language."""
    edition_id: str = ""
    """The short name the edition answers to: ``--profile <id>@<edition_id>``. It
    is the file the edition lives in (without ``.json``) and nothing else."""
    current: bool = True
    """Whether this is the edition in force, which a bare ``--profile <id>`` gets."""
    reference: str = ""
    url: str = ""
    summary: str = ""
    summary_es: str = ""
    """The summary in Spanish; :meth:`summary_for` picks the reader's."""
    reference_es: str = ""
    """Which sections of the document the profile encodes, in Spanish; :meth:`reference_for`
    picks the reader's."""
    notes: str = ""
    notes_es: str = ""
    """The notes in Spanish; :meth:`notes_for` picks the reader's."""
    allowed_protocols: Optional[List[str]] = None
    disallowed_protocols: List[str] = field(default_factory=list)
    disallowed_cipher_tags: List[str] = field(default_factory=list)
    allowed_cipher_suites: Optional[List[str]] = None
    """An allowlist of exact IANA cipher-suite names. A document that publishes a table
    of authorised suites (BSI Table 3/13, CNSA, FIPS) is encoded here rather than by
    shape-tag, because a tag cannot tell AES from ChaCha20."""
    allowed_groups: Optional[List[str]] = None
    disallowed_groups: List[str] = field(default_factory=list)
    min_group_ec_bits: Optional[int] = None
    """The smallest elliptic curve a key exchange may use, by its size in bits (the classical
    half of a hybrid included): ANSSI RègleCourbeElliptiqueGFp, Mozilla ``ecdh_param_size``."""
    min_group_dh_bits: Optional[int] = None
    """The smallest finite-field group (``ffdhe*``, or the measured ``DHE-<bits>`` prime) a key
    exchange may use: ANSSI RègleLogDiscretGFp, Mozilla ``dh_param_size``."""
    allowed_signature_algorithms: Optional[List[str]] = None
    disallowed_signature_algorithms: List[str] = field(default_factory=list)
    min_rsa_bits: Optional[int] = None
    min_ec_bits: Optional[int] = None
    disallow_sha1_certificate: bool = False
    allowed_certificate_keys: Optional[List[str]] = None
    """The leaf key types the document permits, by the parser's name (``ML-DSA-87``):
    CNSA 2.0 certificates "MUST be signed by ML-DSA-87"."""
    allowed_certificate_signatures: Optional[List[str]] = None
    """The signature algorithms the leaf may be signed with, by the parser's name."""
    require_revocation_info: bool = False
    """The leaf must point to its revocation status: a CRL distribution point or an OCSP
    responder (CNSA 2.0 TLS profile, section 11)."""
    require_post_quantum: bool = False
    """The service must establish keys post-quantum: a server whose groups are all classical
    (or that has no TLS 1.3 at all, where no post-quantum group exists) fails it."""
    forbid_early_data: bool = False
    """The service must not offer TLS 1.3 0-RTT early data."""
    min_security_strength: Optional[int] = None
    """The minimum effective security strength in bits the service must reach, read from
    ``endpoint.strength`` (NIST SP 800-57 Part 1). ``None`` when the document states no
    single figure (ANSSI publishes none on purpose)."""
    require_ocsp_stapling: bool = False
    require_ocsp_stapling_when_ocsp_url: bool = False
    """OCSP stapling is required only of a leaf that names an OCSP responder (NIST SP 800-52r2
    3.4.1.5: "a server with a certificate issued by a CA that supports OCSP shall include the
    certificate status")."""
    reject_client_renegotiation: bool = False
    """The server must refuse a renegotiation the client initiates (BSI TR-02102-2 3.3.4.1). Only
    the active probe measures it: without ``--active`` the rule is not assessed."""
    required_tls_features: List[str] = field(default_factory=list)
    """TLS extensions the server must support, by :class:`~.models.TlsFeatures` field
    (``secure_renegotiation``, ``extended_master_secret``): judged only when the service speaks
    a version below TLS 1.3, which is where those extensions exist."""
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
    dkim_min_rsa_bits: int = 1024
    """The smallest RSA DKIM key that counts as deployed (RFC 8301 3.2: 1024; NIST: 2048)."""
    dkim_ed25519: bool = True
    """Whether an Ed25519 DKIM key counts (RFC 8463); NIST SP 800-177r1 does not approve it."""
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
    """Every mail exchanger of the MX RRset must offer STARTTLS or implicit TLS (RFC 3207);
    one not reached leaves it not assessed."""
    require_tls_signaling: bool = False
    """At least one of DANE or enforced MTA-STS must be published -- the "signal TLS usage"
    requirement that accepts either mechanism (NIST SP 800-177 5.3), unlike ``require_dane``."""
    require_dnssec: bool = False
    """The domain's zone must be DNSSEC-signed (the root of trust for DANE)."""

    def summary_for(self, language: str) -> str:
        """The profile's one-line summary in ``language`` (English when it has none)."""
        return self.summary_es if language == "es" and self.summary_es else self.summary

    def notes_for(self, language: str) -> str:
        """The encoder's notes in ``language`` (English when they have no translation): a
        report in Spanish carries them in Spanish, even where only a program reads them."""
        return self.notes_es if language == "es" and self.notes_es else self.notes

    def reference_for(self, language: str) -> str:
        """Which sections of the document the profile encodes, in ``language`` (English when
        it has no translation)."""
        return self.reference_es if language == "es" and self.reference_es else self.reference

    def edition_for(self, language: str) -> str:
        """The edition as a reader sees it: the same neutral data in every language, with the
        places it names written by the tool («Annex A» / «anexo A») said in ``language``
        (rule 55); a document's own title stays as published."""
        return place_text(self.edition, Translator(language, MESSAGES))

    def authority_for(self, language: str) -> str:
        """The publisher in ``language``: its name is a proper name, the country it is from
        is report text -- «ANSSI (Francia)» / «ANSSI (France)»."""
        return _authority(self.authority, language)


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
    early_data = data.get("early_data", {})
    features = data.get("tls_features", {})
    renegotiation = data.get("renegotiation", {})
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
        summary_es=data.get("summary_es", ""),
        reference_es=data.get("reference_es", ""),
        notes=data.get("notes", ""),
        notes_es=data.get("notes_es", ""),
        allowed_protocols=protocols.get("allow"),
        disallowed_protocols=list(protocols.get("disallow", [])),
        disallowed_cipher_tags=list(cipher_tags.get("disallow", [])),
        allowed_cipher_suites=cipher_suites.get("allow"),
        allowed_groups=groups.get("allow"),
        disallowed_groups=list(groups.get("disallow", [])),
        min_group_ec_bits=groups.get("min_ec_bits"),
        min_group_dh_bits=groups.get("min_dh_bits"),
        allowed_signature_algorithms=signatures.get("allow"),
        disallowed_signature_algorithms=list(signatures.get("disallow", [])),
        min_rsa_bits=certificate.get("min_rsa_bits"),
        min_ec_bits=certificate.get("min_ec_bits"),
        disallow_sha1_certificate=bool(certificate.get("disallow_sha1", False)),
        allowed_certificate_keys=certificate.get("allow_key_types"),
        allowed_certificate_signatures=certificate.get("allow_signatures"),
        require_revocation_info=bool(certificate.get("require_revocation_info", False)),
        require_post_quantum=bool(data.get("require_post_quantum", False)),
        forbid_early_data=bool(early_data.get("forbid", False)),
        min_security_strength=data.get("minimum_security_strength"),
        require_ocsp_stapling=bool(ocsp.get("require", False)),
        require_ocsp_stapling_when_ocsp_url=bool(ocsp.get("require_when_ocsp_url", False)),
        required_tls_features=list(features.get("require", [])),
        reject_client_renegotiation=bool(renegotiation.get("reject_client_initiated", False)),
        forbidden_local_categories=list(data.get("forbid_local_categories", [])),
        require_spf=bool(mail.get("require_spf", False)),
        require_spf_reject=bool(mail.get("require_spf_reject", False)),
        require_dkim=bool(mail.get("require_dkim", False)),
        dkim_min_rsa_bits=int(mail.get("dkim_min_rsa_bits", 1024)),
        dkim_ed25519=bool(mail.get("dkim_ed25519", True)),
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
    supported: List[str], profile: Profile, violations: List[ComplianceViolation],
    t: Translator,
) -> None:
    for protocol_id in supported:
        if profile.allowed_protocols is not None and protocol_id not in profile.allowed_protocols:
            violations.append(
                ComplianceViolation("protocol", protocol_name(protocol_id),
                                    t("cmp.v.not_permitted"))
            )
        elif protocol_id in profile.disallowed_protocols:
            violations.append(
                ComplianceViolation("protocol", protocol_name(protocol_id),
                                    t("cmp.v.disallowed")))


def _cipher_violations(
    endpoint: EndpointResult,
    profile: Profile,
    violations: List[ComplianceViolation],
    unverified: List[str],
    t: Translator,
) -> None:
    allow = profile.allowed_cipher_suites
    for suite in endpoint.cipher_suites:
        offending = sorted(
            tag for tag in cipher_suite_tags(suite.name) if tag in profile.disallowed_cipher_tags
        )
        if offending:
            violations.append(
                ComplianceViolation("cipher", suite.name,
                                    t("cmp.v.disallowed_tags", tags=", ".join(offending)))
            )
        elif allow is not None and suite.name not in allow:
            violations.append(
                ComplianceViolation("cipher", suite.name, t("cmp.v.not_authorised"))
            )
    if allow is not None and not endpoint.cipher_suites:
        unverified.append(t("cmp.unv.cipher_suites"))


#: The size in bits of each elliptic curve a key exchange may use -- of the classical half, for
#: a post-quantum hybrid. Curve25519 and Curve448 count as the 256- and 448-bit curves they are
#: specified as (Mozilla lists X25519 beside P-256 under ``ecdh_param_size: 256``); every curve
#: here has a prime-order subgroup of about its size, which is what ANSSI's 250-bit rule reads.
_GROUP_EC_BITS: Dict[str, int] = {
    "secp192r1": 192, "secp224r1": 224, "secp256r1": 256, "secp384r1": 384, "secp521r1": 521,
    "x25519": 256, "x448": 448,
    "brainpoolP256r1": 256, "brainpoolP384r1": 384, "brainpoolP512r1": 512,
    "brainpoolP256r1tls13": 256, "brainpoolP384r1tls13": 384, "brainpoolP512r1tls13": 512,
    "X25519MLKEM768": 256, "X25519Kyber768Draft00": 256, "SecP256r1MLKEM768": 256,
    "SecP384r1MLKEM1024": 384,
}
_FFDHE = re.compile(r"^(?:ffdhe|DHE-)(\d+)$")


def group_size(name: str) -> Tuple[Optional[str], Optional[int]]:
    """``("ec", bits)`` or ``("dh", bits)`` for a key-exchange group, ``(None, None)`` for one
    that is neither (pure ML-KEM): a size rule says nothing about it. DHE parameters that are
    no group are ``("dh", 0)``: every size rule fails them (R13-01)."""
    if name == DHE_INVALID:
        return "dh", 0
    if name in _GROUP_EC_BITS:
        return "ec", _GROUP_EC_BITS[name]
    finite = _FFDHE.match(name)
    if finite is not None:
        return "dh", int(finite.group(1))
    return None, None


def _group_violations(
    endpoint: EndpointResult,
    profile: Profile,
    violations: List[ComplianceViolation],
    unverified: List[str],
    t: Translator,
) -> None:
    allow = profile.allowed_groups
    for group in endpoint.groups:
        kind, bits = group_size(group.name)
        if allow is not None and group.name not in allow:
            violations.append(
                ComplianceViolation("group", group.name, t("cmp.v.not_permitted"))
            )
        elif group.name in profile.disallowed_groups:
            violations.append(ComplianceViolation("group", group.name, t("cmp.v.disallowed")))
        elif kind == "ec" and profile.min_group_ec_bits and bits is not None and (
                bits < profile.min_group_ec_bits):
            violations.append(ComplianceViolation(
                "group", group.name, t("cmp.v.below_bits", bits=profile.min_group_ec_bits)))
        elif kind == "dh" and profile.min_group_dh_bits and bits is not None and (
                bits < profile.min_group_dh_bits):
            violations.append(ComplianceViolation(
                "group", group.name, t("cmp.v.not_a_group") if bits == 0
                else t("cmp.v.below_bits", bits=profile.min_group_dh_bits)))
    if allow is not None and not endpoint.groups:
        unverified.append(t("cmp.unv.groups"))


def _signature_violations(
    endpoint: EndpointResult,
    profile: Profile,
    violations: List[ComplianceViolation],
    unverified: List[str],
    t: Translator,
) -> None:
    allow = profile.allowed_signature_algorithms
    for name in endpoint.signature_algorithms:
        if allow is not None and name not in allow:
            violations.append(
                ComplianceViolation("signature", name, t("cmp.v.not_permitted"))
            )
        elif name in profile.disallowed_signature_algorithms:
            violations.append(ComplianceViolation("signature", name, t("cmp.v.disallowed")))
    if allow is not None and not endpoint.signature_algorithms:
        unverified.append(t("cmp.unv.signatures"))


def _certificate_violations(
    endpoint: EndpointResult,
    profile: Profile,
    violations: List[ComplianceViolation],
    unverified: List[str],
    t: Translator,
) -> None:
    requires_certificate = bool(
        profile.min_rsa_bits or profile.min_ec_bits or profile.disallow_sha1_certificate
        or profile.allowed_certificate_keys is not None
        or profile.allowed_certificate_signatures is not None or profile.require_revocation_info
    )
    chain = endpoint.certificate
    if chain is None or chain.leaf is None:
        # A certificate requirement that was never measured is not met -- it is skipped; passing it
        # silently is how a scanner certifies a service it never understood (see evaluate_profile).
        if requires_certificate:
            unverified.append(t("cmp.unv.certificate"))
        return
    leaf = chain.leaf
    if profile.min_rsa_bits and leaf.key_type == "RSA":
        if leaf.key_bits is None:
            unverified.append(t("cmp.unv.rsa_size", bits=profile.min_rsa_bits))
        elif leaf.key_bits < profile.min_rsa_bits:
            violations.append(ComplianceViolation(
                "certificate", t("cmp.s.key", kind="RSA", bits=leaf.key_bits),
                t("cmp.v.below_bits", bits=profile.min_rsa_bits)))
    if profile.min_ec_bits and leaf.key_type == "EC":
        if leaf.key_bits is None:
            unverified.append(t("cmp.unv.ec_size", bits=profile.min_ec_bits))
        elif leaf.key_bits < profile.min_ec_bits:
            violations.append(ComplianceViolation(
                "certificate", t("cmp.s.key", kind="EC", bits=leaf.key_bits),
                t("cmp.v.below_bits", bits=profile.min_ec_bits)))
    if profile.disallow_sha1_certificate:
        if not leaf.signature_algorithm:
            unverified.append(t("cmp.unv.sha1"))
        elif "sha1" in leaf.signature_algorithm.lower():
            violations.append(ComplianceViolation(
                "certificate", leaf.signature_algorithm, t("cmp.v.sha1")))
    keys = profile.allowed_certificate_keys
    if keys is not None and leaf.key_type and leaf.key_type not in keys:
        violations.append(ComplianceViolation(
            "certificate", leaf.key_type, t("cmp.v.cert_key", allowed=", ".join(keys))))
    signatures = profile.allowed_certificate_signatures
    if signatures is not None:
        if not leaf.signature_algorithm:
            unverified.append(t("cmp.unv.cert_signature"))
        elif leaf.signature_algorithm not in signatures:
            violations.append(ComplianceViolation(
                "certificate", leaf.signature_algorithm,
                t("cmp.v.cert_signature", allowed=", ".join(signatures))))
    if profile.require_revocation_info and not (leaf.ocsp_url or leaf.crl_urls):
        violations.append(ComplianceViolation(
            "certificate", t("cmp.s.revocation"), t("cmp.v.revocation")))


def _post_quantum_violation(
    endpoint: EndpointResult,
    profile: Profile,
    violations: List[ComplianceViolation],
    unverified: List[str],
    t: Translator,
) -> None:
    if not profile.require_post_quantum:
        return
    tls13 = any(protocol.id == "tls1_3" and protocol.supported for protocol in endpoint.protocols)
    status = endpoint.post_quantum
    if not tls13 or status is PostQuantumStatus.NOT_READY:
        # TLS 1.2 has no post-quantum key exchange at all: a service without 1.3 cannot meet it
        violations.append(ComplianceViolation(
            "group", t("cmp.s.post_quantum"), t("cmp.v.post_quantum")))
    elif status is PostQuantumStatus.UNKNOWN:
        unverified.append(t("cmp.unv.post_quantum"))


def _early_data_violation(
    endpoint: EndpointResult,
    profile: Profile,
    violations: List[ComplianceViolation],
    unverified: List[str],
    t: Translator,
) -> None:
    if not profile.forbid_early_data:
        return
    features = endpoint.features
    if features is None or features.early_data is None:
        if any(p.id == "tls1_3" and p.supported for p in endpoint.protocols):
            unverified.append(t("cmp.unv.early_data"))
    elif features.early_data:
        violations.append(ComplianceViolation(
            "feature", t("cmp.s.early_data"), t("cmp.v.early_data")))


def _strength_violation(
    endpoint: EndpointResult,
    profile: Profile,
    violations: List[ComplianceViolation],
    unverified: List[str],
    t: Translator,
) -> None:
    minimum = profile.min_security_strength
    if minimum is None:
        return
    strength = endpoint.strength
    if strength is None or strength.effective_bits is None:
        unverified.append(t("cmp.unv.strength", bits=minimum))
        return
    if strength.effective_bits < minimum:
        violations.append(ComplianceViolation(
            "strength", t("cmp.s.strength", bits=strength.effective_bits),
            t("cmp.v.below_bits", bits=minimum)))


def _ocsp_violation(
    endpoint: EndpointResult,
    profile: Profile,
    violations: List[ComplianceViolation],
    unverified: List[str],
    t: Translator,
) -> None:
    required = profile.require_ocsp_stapling
    if profile.require_ocsp_stapling_when_ocsp_url:
        chain = endpoint.certificate
        if chain is None or chain.leaf is None:
            unverified.append(t("cmp.unv.ocsp"))
            return
        required = required or bool(chain.leaf.ocsp_url)
    if not required:
        return
    features = endpoint.features
    if features is None or features.ocsp_stapling is None:
        unverified.append(t("cmp.unv.ocsp"))
    elif not features.ocsp_stapling:
        violations.append(ComplianceViolation(
            "certificate", t("cmp.s.ocsp"), t("cmp.v.ocsp")))


#: The TLS extensions a profile can require, and the protocol versions they exist in.
_FEATURE_VERSIONS = {
    "secure_renegotiation": ("ssl3", "tls1_0", "tls1_1", "tls1_2"),
    "extended_master_secret": ("tls1_0", "tls1_1", "tls1_2"),
    "encrypt_then_mac": ("ssl3", "tls1_0", "tls1_1", "tls1_2"),
}
#: Extensions that only matter for some suites: Encrypt-then-MAC protects CBC records alone
#: (RFC 7366 2), so a service without a CBC suite has nothing for it to protect.
_FEATURE_NEEDS_CBC = frozenset({"encrypt_then_mac"})


def _feature_violations(
    endpoint: EndpointResult,
    profile: Profile,
    violations: List[ComplianceViolation],
    unverified: List[str],
    t: Translator,
) -> None:
    """The TLS extensions the profile makes mandatory (NIST SP 800-52r2 3.4.1), judged only
    on a service that speaks a version they belong to."""
    supported = {protocol.id for protocol in endpoint.protocols if protocol.supported}
    for name in profile.required_tls_features:
        versions = set(_FEATURE_VERSIONS.get(name, ()))
        if not supported & versions:
            continue
        if name in _FEATURE_NEEDS_CBC and not any(
                "cbc" in cipher_suite_tags(suite.name) and versions & set(suite.protocols)
                for suite in endpoint.cipher_suites):
            continue
        value = getattr(endpoint.features, name, None) if endpoint.features else None
        if value is None:
            unverified.append(t("cmp.unv.feature", feature=t(f"cmp.s.feature.{name}")))
        elif not value:
            violations.append(ComplianceViolation(
                "feature", t(f"cmp.s.feature.{name}"), t("cmp.v.feature")))


#: What a policy-conformance profile reads through the local policy's certificate class that
#: only the active probes measure: whether the leaf is revoked (OCSP and CRL are fetched
#: behind --active). Without them that part is not assessed, never a pass.
def _active_inputs(
    endpoint: EndpointResult,
    profile: Profile,
    unverified: List[str],
    t: Translator,
) -> None:
    if profile.kind != "policy-conformance" or endpoint.active_probes is True:
        return
    if _names_revocation(endpoint):
        unverified.append(t("cmp.unv.active_revocation"))


def _names_revocation(endpoint: EndpointResult) -> bool:
    """Whether a certificate the revocation check would ask about -- one of a served chain,
    not self-signed -- names an ``http://`` OCSP responder or CRL. With none named there is no
    revocation to look up, so its not being looked up leaves nothing unmeasured (R6-03)."""
    chains = [endpoint.certificate] if endpoint.certificate is not None else []
    chains += list(endpoint.other_certificate_chains)
    for chain in chains:
        for cert in chain.certificates:
            urls = list(cert.ocsp_urls) + ([cert.ocsp_url] if cert.ocsp_url else [])
            urls += list(cert.crl_urls)
            if not cert.is_self_signed and any(
                    url[:7].lower() == "http://" for url in urls):
                return True
    return False


#: The vulnerabilities the active renegotiation probe confirms: the server accepted a
#: renegotiation the client started.
_CLIENT_RENEGOTIATION = frozenset({"CLIENT-RENEGOTIATION", "INSECURE-RENEGOTIATION"})


def _renegotiation_violation(
    endpoint: EndpointResult,
    profile: Profile,
    violations: List[ComplianceViolation],
    unverified: List[str],
    t: Translator,
) -> None:
    """A renegotiation the client initiates must be refused. Only the active probe asks it: when
    it did not run, or ran and asked nothing (no handshake completed, its measure lost), the
    rule is not assessed -- never a pass (the probes it did not send say nothing about the
    server; R5-01, R5-05)."""
    if not profile.reject_client_renegotiation:
        return
    supported = {protocol.id for protocol in endpoint.protocols if protocol.supported}
    if not supported - {"tls1_3"}:
        return  # TLS 1.3 has no renegotiation at all (RFC 8446 4.1.2)
    if endpoint.active_probes is not True:
        unverified.append(t("cmp.unv.active_renegotiation"))
    elif "renegotiation" in endpoint.probes_not_tested:
        unverified.append(t("cmp.unv.renegotiation_untested"))
    elif any(match.id in _CLIENT_RENEGOTIATION for match in endpoint.vulnerabilities):
        violations.append(ComplianceViolation(
            "feature", t("cmp.s.client_renegotiation"), t("cmp.v.client_renegotiation")))


def _local_policy_violations(
    endpoint: EndpointResult,
    profile: Profile,
    violations: List[ComplianceViolation],
    unverified: List[str],
    t: Translator,
) -> None:
    if not endpoint.classes:
        unverified.append(t("cmp.unv.local_policy"))
        return
    forbidden = set(profile.forbidden_local_categories)
    for class_assessment in endpoint.classes:
        for algorithm in class_assessment.algorithms:
            if algorithm.category.value in forbidden:
                violations.append(
                    ComplianceViolation(
                        class_assessment.key, algorithm.name,
                        t("cmp.v.local_category",
                          category=t(f"rep.cat.{algorithm.category.value}")),
                    )
                )


def evaluate_profile(
    endpoint: EndpointResult, profile: Profile, t: Optional[Translator] = None,
) -> ComplianceResult:
    """Evaluate one mail service against one profile.

    ``t`` words the violations and the requirements that could not be judged in the
    reader's language (English when not given); the subjects they name -- a suite, a group,
    a protocol id -- are data and stay as the wire spelled them."""
    t = t or _EN
    outcome = _result_metadata(profile, t.language)

    supported = [protocol.id for protocol in endpoint.protocols if protocol.supported]
    if not supported:
        outcome.status = ComplianceStatus.NOT_ASSESSED
        outcome.unverified = [t("cmp.unv.no_protocols")]
        return outcome

    violations: List[ComplianceViolation] = []
    unverified: List[str] = []

    if profile.kind == "policy-conformance":
        _local_policy_violations(endpoint, profile, violations, unverified, t)
        _active_inputs(endpoint, profile, unverified, t)
    else:
        _protocol_violations(supported, profile, violations, t)
        _cipher_violations(endpoint, profile, violations, unverified, t)
        _group_violations(endpoint, profile, violations, unverified, t)
        _signature_violations(endpoint, profile, violations, unverified, t)
        _certificate_violations(endpoint, profile, violations, unverified, t)
        _strength_violation(endpoint, profile, violations, unverified, t)
        _ocsp_violation(endpoint, profile, violations, unverified, t)
        _feature_violations(endpoint, profile, violations, unverified, t)
        _renegotiation_violation(endpoint, profile, violations, unverified, t)
        _post_quantum_violation(endpoint, profile, violations, unverified, t)
        _early_data_violation(endpoint, profile, violations, unverified, t)
    _unmeasured_inputs(endpoint, unverified, t)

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


def _unmeasured_inputs(
    endpoint: EndpointResult, unverified: List[str], t: Translator,
) -> None:
    """A profile whose inputs were not all measured is not a pass (R4-02): what the scan could
    not measure -- the versions, the suites, the groups, the signatures, the certificate, the
    active probes... -- may hold exactly what the profile forbids. One list for every rule
    (R5-05): what the service left unmeasured, every item of it, with no exception for the
    active probes (a profile rule reads them: client-initiated renegotiation). Each such input
    is said; a violation found in what was measured still fails the profile. A report of an
    older version that only says ``incomplete`` names no input, and is not a pass either."""
    items = list(endpoint.unmeasured)
    if items:
        labels = []
        for item in items:
            key = f"rep.unmeasured.{item}"
            text = t(key)
            labels.append(item if text == key else text)
        unverified.append(t("cmp.unv.unmeasured", items=", ".join(labels)))
    elif endpoint.incomplete and not endpoint.unmeasured:
        unverified.append(t("cmp.unv.unmeasured", items=t("rep.unmeasured.unspecified")))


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


def _dkim_deployed(policies: DomainPolicies, profile: Profile) -> bool:
    """Whether a usable DKIM key is published: parsed, not revoked (an empty ``p=`` is a
    revoked key, RFC 6376 3.6.1), and of an algorithm and size the profile approves --
    NIST SP 800-177r1 Rec. 4-3 (p. 37): "shall only use keys with approved algorithms and
    lengths", which table 4-3 (p. 36) gives as RSA 2048 and not (yet) Ed25519."""
    return any(
        key.present and key.error is None and not key.revoked and (
            (key.key_type == "RSA" and (key.key_bits or 0) >= profile.dkim_min_rsa_bits)
            or (key.key_type.lower() == "ed25519" and profile.dkim_ed25519))
        for key in policies.dkim)


def _spf_effective(spf: Optional[SpfPolicy]) -> bool:
    """Whether an SPF record actually protects the domain: published and not a permerror.

    RFC 7208: two ``v=spf1`` records (4.5), recursive lookups over the limit of ten (4.6.4), an
    unresolvable include (5.2/6.1), or a syntax error anywhere in the record or in one it pulls
    in (4.6) are each a permerror -- receivers ignore SPF entirely. Such a record is present but
    protects nothing, so it meets no require-SPF requirement; certifying it would contradict
    the tool's own findings (SPF-MULTIPLE, SPF-LOOKUPS, SPF-INCLUDE-BROKEN, SPF-PERMERROR).
    """
    return (
        spf is not None and spf.present and not spf.multiple_records
        and not spf.exceeds_lookup_limit and not spf.broken_includes and not spf.syntax_errors
        # A record that authorises any sender -- +all, a range wider than /8 or /16, an
        # include of a pass-all record -- protects nothing either (RFC 7208 5.2, 5.6).
        and not spf_module.passes_everyone(spf)
        # An include/redirect whose lookup got no answer is a temperror (RFC 7208 5.2): what the
        # record decides is not known, so it is not certified as protecting (R4-03).
        and not spf.lookup_errors
    )


def _spf_unknown(spf: Optional[SpfPolicy]) -> bool:
    """Whether a require-SPF requirement cannot be judged: the record's lookup, or that of an
    include/redirect it pulls in, got no answer, and nothing that WAS read already shows it
    protects nothing (a second record, too many lookups, a target without SPF, a syntax error,
    a term that passes everyone -- each a fact whatever the unread part says)."""
    if not policy_findings.spf_unread(spf):
        return False
    if spf is None or not spf.present:
        return True
    proven = (spf.multiple_records or spf.exceeds_lookup_limit or spf.broken_includes
              or spf.syntax_errors or spf_module.passes_everyone(spf))
    return not proven


def _spf_subject(spf: Optional[SpfPolicy], t: Translator) -> str:
    """What is wrong with an SPF record that protects nothing, in a profile violation."""
    if spf is None or not spf.present:
        return t("cmp.s.no_record")
    if spf_module.passes_everyone(spf):
        return t("cmp.s.passes_all")
    return t("cmp.s.permerror")


def _mtasts_protects(result: MailTargetResult, host: str) -> Optional[bool]:
    """Whether the domain's MTA-STS policy makes a sender require authenticated TLS to
    ``host``: :func:`.mtasts.protects`, the same answer the STARTTLS-stripping check gives
    (a single valid record, ``enforce``, a certificate that validated, ``host`` in ``mx``).

    ``None`` when the policy would protect ``host`` but its HTTPS certificate was not checked
    (no trust store, ``--no-trust``): RFC 8461 3.3 has a sender discard a policy it cannot
    authenticate, so whether it protects anything is unknown -- not a pass. A policy flagged
    ``MTASTS-POLICY-CERT-INVALID`` protects nothing (also in a report read back from before
    ``authenticated`` was recorded). ``None`` too when the ``_mta-sts`` lookup got no answer
    (R4-04): no policy is not established.
    """
    policy = result.policies.mtasts if result.policies is not None else None
    if policy_findings.lookup_failed(policy):
        return None  # the _mta-sts lookup got no answer: whether a policy exists is not known
    if policy is None or any(
            finding.id == "MTASTS-POLICY-CERT-INVALID" for finding in result.findings):
        return False
    if mtasts_module.protects(policy, host):
        return True
    if mtasts_module.undetermined(policy, host):
        # Its certificate was not checked, or a published policy's fetch got no answer (it may
        # be in enforce): not known -- the same answer the STARTTLS-stripping check gives.
        return None
    return False


def _mtasts_cert_note(policies: DomainPolicies, hosts: List[str], t: Translator) -> str:
    """Why the policy's certificate was not checked, as it was: no answer (the certificate, or
    an intermediate it needed by AIA), or no trust store (R6-04)."""
    policy = policies.mtasts
    unanswered = policy is not None and policy.authentication_note == "no-answer"
    key = "cmp.unv.mtasts_cert_unanswered" if unanswered else "cmp.unv.mtasts_cert"
    return t(key, hosts=", ".join(hosts))


def _mtasts_coverage(result: MailTargetResult) -> Tuple[List[str], List[str]]:
    """``(unprotected, cert_unchecked)`` exchangers for a require-MTA-STS requirement: the
    policy must protect every MX by name (RFC 8461 4.1 -- an unlisted one is exactly the hole).
    It is read from DNS and HTTPS, so whether an exchanger answered the scan does not matter."""
    unprotected: List[str] = []
    cert_unchecked: List[str] = []
    for host in _mx_hosts(result):
        protected = _mtasts_protects(result, host)
        if protected is None:
            cert_unchecked.append(host)
        elif not protected:
            unprotected.append(host)
    return unprotected, cert_unchecked


def _mx_hosts(result: MailTargetResult) -> List[str]:
    """The exchangers NIST SP 800-177r1 Rec. 5-3 (p. 69) means by "all mail servers listed in
    the domain's MX Resource Record set": every MX record's host -- also one that was not
    scanned (past the cap, an invalid name, no address) -- lower-cased, once each. A domain
    with no MX record is its own exchanger (RFC 5321 5.1): the hosts scanned on port 25, or
    the domain itself."""
    hosts: List[str] = []
    names = [record.exchange for record in result.mx_records] or [
        endpoint.host for endpoint in result.endpoints if endpoint.port == 25] or [
        result.target.host]
    for name in names:
        host = name.rstrip(".").lower()
        if host and host not in hosts:
            hosts.append(host)
    return hosts


def _relay(result: MailTargetResult, host: str) -> Optional[EndpointResult]:
    """The scan of ``host`` on the SMTP relay port (25), where DANE and MTA-STS apply."""
    return next((endpoint for endpoint in result.endpoints if endpoint.port == 25
                 and endpoint.host.rstrip(".").lower() == host), None)


def dane_undetermined(dane: Optional[DaneInfo]) -> bool:
    """Whether the service's DANE could not be established: its TLSA lookup got no answer, or
    it publishes TLSA records whose DNSSEC could not be validated (no answer on the chain, an
    algorithm this validator lacks). Neither is "no DANE" (R4-04)."""
    return dane is not None and (
        dane.error is not None or (bool(dane.records) and dane.dnssec_validated is None))


def _dane_protects(endpoint: EndpointResult) -> bool:
    """Whether a reachable exchanger presents a chain matching its DNSSEC-authenticated TLSA
    record. RFC 7672 2.1: DANE authenticates only when the served certificate actually matches;
    an authenticated record the chain does NOT match (``matches is False``) is an
    authentication failure -- a real DANE-enforcing MTA refuses delivery -- so presence of the
    record alone would certify as protected an exchanger that would in fact be rejected."""
    dane = endpoint.dane
    return (dane is not None and bool(dane.records) and dane.dnssec_validated is True
            and dane.matches is True)


@dataclass
class _Coverage:
    """How the exchangers of the MX RRset stand against a "for all mail servers" requirement."""

    unprotected: List[str] = field(default_factory=list)
    """Known to be protected by neither DANE nor MTA-STS: the requirement is not met."""
    unmeasured: List[str] = field(default_factory=list)
    """Did not answer on port 25, and whether DANE protects it could not be established."""
    undetermined: List[str] = field(default_factory=list)
    """Answered, but whether DANE (or, with MTA-STS, the domain's policy) protects it could not
    be established: a TLSA or ``_mta-sts`` lookup without an answer, a TLSA whose DNSSEC could
    not be validated (R4-04)."""
    cert_unchecked: List[str] = field(default_factory=list)
    """Only an MTA-STS policy whose HTTPS certificate was not checked would protect it."""


def _mx_coverage(result: MailTargetResult, *, use_mtasts: bool) -> _Coverage:
    """Every MX of the RRset on port 25, against DANE (and MTA-STS when ``use_mtasts``).

    A reachable MX is protected by DANE when its chain matches an authenticated TLSA record
    (:func:`_dane_protects`). One that did not answer is not dropped from "all" (NIST SP
    800-177r1 Rec. 5-3, p. 69): it is judged by what is known without connecting. The scan
    looks its ``_25._tcp`` TLSA up: an authenticated record (``dane_downgrade``) protects it,
    an established absence (``tlsa_absent``) leaves only an authenticated MTA-STS policy naming
    it, and a lookup that could not say -- or an MX the scan never tried (past the cap, an
    invalid name) -- is not measured: the outcome says so, never "met". One unprotected MX is
    where an attacker steers delivery (block the protected one, strip STARTTLS on the other).
    """
    coverage = _Coverage()
    for host in _mx_hosts(result):
        endpoint = _relay(result, host)
        measured = endpoint is not None and endpoint.reachable
        if endpoint is not None and (
                _dane_protects(endpoint) if measured else endpoint.dane_downgrade):
            continue
        by_policy = _mtasts_protects(result, host) if use_mtasts else False
        if by_policy:
            continue
        policy_unknown = use_mtasts and result.policies is not None and \
            policy_findings.lookup_failed(result.policies.mtasts)
        dane_unknown = measured and endpoint is not None and dane_undetermined(endpoint.dane)
        if by_policy is None and not policy_unknown:
            coverage.cert_unchecked.append(host)
        elif measured and (policy_unknown or dane_unknown):
            coverage.undetermined.append(host)
        elif measured or (endpoint is not None and endpoint.tlsa_absent and not policy_unknown):
            coverage.unprotected.append(host)
        else:
            coverage.unmeasured.append(host)
    return coverage


def _starttls_coverage(result: MailTargetResult) -> Tuple[bool, List[str]]:
    """``(every_measured_offers_tls, unmeasured_hosts)`` over EVERY exchanger of the MX RRset
    on port 25 (:func:`_mx_hosts`): one that answered must offer STARTTLS (or be implicit TLS);
    one that was not reached -- down, filtered, past the cap -- was not checked, and is named
    as such instead of leaving the "every" (NIST SP 800-177r1 Rec. 5-3, decision 14)."""
    offers = True
    unmeasured: List[str] = []
    for host in _mx_hosts(result):
        relay = _relay(result, host)
        if relay is None or not relay.reachable:
            unmeasured.append(host)
        elif not (relay.implicit_tls or relay.starttls_accepted):
            offers = False
    return offers, unmeasured


#: The countries the profiles' authorities name, by their English name: report text, so
#: translated (the standard's own name is a proper name and is not).
_COUNTRIES = ("France", "Germany", "Spain")


def _authority(authority: str, language: str) -> str:
    """The profile's authority with its country in ``language``: «ANSSI (Francia)»."""
    t = Translator(language, MESSAGES)
    for country in _COUNTRIES:
        authority = authority.replace(f"({country})", f"({t(f'cmp.country.{country.lower()}')})")
    return authority


#: The words the tool writes to name a place in a document -- a table, an appendix, an annex,
#: a requirement, a recommendation, a control -- each with the key that says it in the
#: reader's language. A section sign, a page or a paragraph is the same in both; a name the
#: document gives itself in its own language («Tabla 4-1», «RègleHachage») is left alone.
_PLACE_WORDS = {
    "Tables": "exp.place.tables", "Table": "exp.place.table",
    "Appendix": "exp.place.appendix", "Annex": "exp.place.annex",
    "Req": "exp.place.requirement", "Rec.": "exp.place.recommendation",
    "Control": "exp.place.control", "&": "exp.place.and",
}
_PLACE = re.compile(r"(?<![\w.])(Tables|Table|Appendix|Annex|Req|Rec\.|Control|&)(?=\s|$|,)")


def place_text(text: str, t: Translator) -> str:
    """A place in a document as the tool writes it («Table 1», «Appendix G», «Req 4.2.1»), in
    ``t``'s language (rule 55): «tabla 1», «apéndice G», «requisito 4.2.1»."""
    return _PLACE.sub(lambda match: t(_PLACE_WORDS[match.group(1)]), text)


def _result_metadata(profile: Profile, language: str = "en") -> ComplianceResult:
    """A ComplianceResult carrying just the profile's identity, before it is judged."""
    return ComplianceResult(
        profile_id=profile.id, name=profile.name,
        authority=profile.authority_for(language),
        reference=profile.reference_for(language), edition=profile.edition_for(language),
        url=profile.url,
        summary=profile.summary_for(language), notes=profile.notes_for(language),
        kind=profile.kind,
    )


def evaluate_domain_profile(
    result: MailTargetResult, profile: Profile, t: Optional[Translator] = None,
) -> ComplianceResult:
    """Evaluate a domain's mail-authentication posture against a ``mail-conformance`` profile.

    Unlike :func:`evaluate_profile` (one service's TLS/crypto), this reads the domain's
    published policy layer (SPF, DKIM, DMARC, MTA-STS, TLS-RPT) and its exchangers' transport
    (STARTTLS, DANE) and DNSSEC. Judged once per domain. A pinned ``host:port`` scan has no
    policy layer, so it is NOT_ASSESSED rather than failed. ``t`` words the outcome, as in
    :func:`evaluate_profile`.
    """
    t = t or _EN
    outcome = _result_metadata(profile, t.language)
    policies = result.policies
    if policies is None:
        outcome.status = ComplianceStatus.NOT_ASSESSED
        outcome.unverified = [t("cmp.unv.not_a_domain")]
        return outcome

    violations: List[ComplianceViolation] = []
    # A record whose lookup got no answer is not missing: what requires it is not assessed
    # (RFC 7208 4.4: a temperror is not none), and neither is anything that needs the MX set
    # when the MX lookup failed.
    if (profile.require_spf or profile.require_spf_reject) and _spf_unknown(policies.spf):
        outcome.unverified.append(
            t("cmp.unv.spf_include_failed") if policies.spf is not None and policies.spf.present
            else t("cmp.unv.lookup_failed", record="SPF"))
    for label, record, required in (
            ("DMARC", policies.dmarc,
             profile.require_dmarc or profile.min_dmarc_policy is not None),
            ("MTA-STS", policies.mtasts, profile.require_mta_sts),
            ("TLS-RPT", policies.tlsrpt, profile.require_tls_rpt)):
        if required and policy_findings.lookup_failed(record):
            outcome.unverified.append(t("cmp.unv.lookup_failed", record=label))
    if profile.require_dkim and not policies.dkim and policies.dkim_error is not None:
        outcome.unverified.append(t("cmp.unv.lookup_failed", record="DKIM"))
    mx_known = not result.mx_lookup_failed
    if not mx_known and (profile.require_dane or profile.require_starttls
                         or profile.require_tls_signaling or profile.require_mta_sts
                         or profile.require_dnssec):
        outcome.unverified.append(t("cmp.unv.mx_lookup_failed"))
    spf = policies.spf
    spf_unknown = _spf_unknown(spf)
    spf_effective = _spf_effective(spf)
    spf_missing = _spf_subject(spf, t)
    if profile.require_spf and not spf_effective and not spf_unknown:
        violations.append(ComplianceViolation("SPF", spf_missing, t("cmp.v.spf")))
    if profile.require_spf_reject and not spf_unknown:
        if not spf_effective:
            violations.append(ComplianceViolation("SPF", spf_missing, t("cmp.v.spf_reject")))
        elif spf is not None and spf.all_qualifier != "-":  # spf is present when it is effective
            subject = f"{spf.all_qualifier}all" if spf.all_qualifier else t("cmp.s.no_all")
            violations.append(ComplianceViolation("SPF", subject, t("cmp.v.spf_reject")))
    if profile.require_dkim and not _dkim_deployed(policies, profile) and not (
            not policies.dkim and policies.dkim_error is not None):
        subject = t("cmp.s.none_found") if not policies.dkim else t(
            "cmp.s.dkim_unapproved", bits=profile.dkim_min_rsa_bits)
        violations.append(ComplianceViolation("DKIM", subject, t("cmp.v.dkim")))
    dmarc = policies.dmarc
    # Two _dmarc records are a permerror (RFC 7489 6.6.3): receivers apply no DMARC at all, so a
    # duplicate record protects nothing even though the first one parses to a valid policy.
    dmarc_valid = (
        dmarc is not None and dmarc.present and dmarc.policy in _DMARC_RANK
        and not dmarc.multiple_records
    )
    dmarc_unknown = policy_findings.lookup_failed(dmarc)
    if profile.require_dmarc and not dmarc_valid and not dmarc_unknown:
        violations.append(ComplianceViolation(
            "DMARC", t("cmp.s.no_valid_record"), t("cmp.v.dmarc")))
    if profile.min_dmarc_policy is not None and not dmarc_unknown:
        policy = dmarc.policy if (dmarc is not None and dmarc_valid) else "none"
        pct = dmarc.pct if (dmarc is not None and dmarc_valid) else None
        if not _dmarc_meets(policy or "none", pct, profile.min_dmarc_policy):
            subject = f"p={policy or 'none'}" + (
                f"; pct={pct}" if pct is not None and pct < 100 else "")
            violations.append(ComplianceViolation(
                "DMARC", subject, t("cmp.v.dmarc_min", policy=profile.min_dmarc_policy)))
    if profile.require_mta_sts and mx_known and not policy_findings.lookup_failed(
            policies.mtasts):
        unprotected, cert_unchecked = _mtasts_coverage(result)
        if unprotected:
            violations.append(ComplianceViolation(
                "MTA-STS", t("cmp.s.not_enforced"), t("cmp.v.mta_sts")))
        if cert_unchecked:
            outcome.unverified.append(_mtasts_cert_note(policies, cert_unchecked, t))
    tlsrpt = policies.tlsrpt
    # Two TLS-RPT records are a permerror (RFC 8460 3): senders act as if none were published.
    if profile.require_tls_rpt and not policy_findings.lookup_failed(tlsrpt) and (
            tlsrpt is None or not tlsrpt.present or tlsrpt.multiple_records):
        subject = t("cmp.s.permerror") if (tlsrpt is not None and tlsrpt.present) \
            else t("cmp.s.no_record")
        violations.append(ComplianceViolation("TLS-RPT", subject, t("cmp.v.tls_rpt")))
    if profile.require_dane and mx_known:
        coverage = _mx_coverage(result, use_mtasts=False)
        if coverage.unprotected:
            violations.append(ComplianceViolation("DANE", t("cmp.s.none"), t("cmp.v.dane")))
        if coverage.unmeasured:
            outcome.unverified.append(
                t("cmp.unv.dane_unmeasured", hosts=", ".join(coverage.unmeasured)))
        if coverage.undetermined:
            outcome.unverified.append(
                t("cmp.unv.dane_undetermined", hosts=", ".join(coverage.undetermined)))
    if profile.require_starttls and mx_known:
        offers, unreached = _starttls_coverage(result)
        if not offers:
            violations.append(ComplianceViolation(
                "STARTTLS", t("cmp.s.missing"), t("cmp.v.starttls")))
        if unreached:
            outcome.unverified.append(
                t("cmp.unv.starttls_unmeasured", hosts=", ".join(unreached)))
    if profile.require_tls_signaling and mx_known:
        coverage = _mx_coverage(result, use_mtasts=True)
        if coverage.unprotected:
            violations.append(ComplianceViolation(
                "TLS-signaling", t("cmp.s.none"), t("cmp.v.tls_signaling")))
        if coverage.unmeasured:
            outcome.unverified.append(
                t("cmp.unv.tls_signaling_unmeasured", hosts=", ".join(coverage.unmeasured)))
        if coverage.undetermined:
            outcome.unverified.append(
                t("cmp.unv.tls_signaling_undetermined", hosts=", ".join(coverage.undetermined)))
        if coverage.cert_unchecked:
            outcome.unverified.append(
                _mtasts_cert_note(policies, coverage.cert_unchecked, t))
    if profile.require_dnssec and mx_known and any(
            finding.id in ("DNSSEC-UNSIGNED", "DNSSEC-BROKEN") for finding in result.findings):
        violations.append(ComplianceViolation(
            "DNSSEC", t("cmp.s.unsigned"), t("cmp.v.dnssec")))
    if profile.require_dnssec and any(
            finding.id == "DNSSEC-UNVERIFIED" for finding in result.findings):
        outcome.unverified.append(t("cmp.unv.dnssec"))

    outcome.violations = violations
    # A requirement that could not be checked is not met: without a violation, the outcome
    # is "not assessed", never "pass".
    outcome.status = (ComplianceStatus.FAIL if violations else
                      ComplianceStatus.NOT_ASSESSED if outcome.unverified else
                      ComplianceStatus.PASS)
    return outcome
