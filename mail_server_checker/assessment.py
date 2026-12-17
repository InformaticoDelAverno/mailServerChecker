"""Turning what a mail service offers into a grade, a verdict and findings.

The policy (``data/algorithms.json``) classifies every protocol version, cipher
suite, key-exchange group and signature; this weighs those classifications into a
score and an A+..F grade, applies the grade caps a serious weakness earns, derives
a verdict from the worst thing on offer, and lists the weaknesses as findings. A
service that carries mail in the clear -- no STARTTLS -- is graded F / insecure
before any of that, because there is no transport security to weigh.
"""

from __future__ import annotations

import re
import time
from typing import Dict, List, Optional, Sequence, Set, Tuple

from . import vulnerabilities
from .i18n import DEFAULT_LANGUAGE, Translator
from .messages import MESSAGES
from .models import (
    CATEGORY_ORDER,
    AlgorithmAssessment,
    CaaInfo,
    CaaRecord,
    Category,
    CertificateChain,
    CertificateInfo,
    ClassAssessment,
    DaneInfo,
    EndpointResult,
    Finding,
    MailTargetResult,
    Recommendation,
    ScoreBreakdown,
    Severity,
    TlsCompressionStatus,
    TlsFeatures,
    TrustStatus,
    Verdict,
    class_label,
    severity_rank,
)
from .policy import Classification, Policy, worst_category
from .remediation import make_finding
from .strength import compute_security_strength
from .tls.constants import cipher_suite_tags

_VERDICT_FOR_CATEGORY: Dict[Category, Verdict] = {
    Category.RECOMMENDED: Verdict.SECURE,
    Category.ACCEPTABLE: Verdict.ACCEPTABLE,
    Category.WEAK: Verdict.WEAK,
    Category.INSECURE: Verdict.INSECURE,
}


def _algorithm(name: str, classification: Classification, policy: Policy) -> AlgorithmAssessment:
    return AlgorithmAssessment(
        name=name,
        category=classification.category,
        tags=list(classification.tags),
        notes=classification.note,
        score=policy.category_score(_scored_category(classification.category)),
    )


def _scored_category(category: Category) -> Category:
    """The category an entry weighs as. Something the policy does not recognise is never
    given the benefit of the doubt: it weighs as weak (and raises ``<class>-unknown``), so an
    unclassified suite, group or signature cannot leave a class reading "recommended"."""
    return Category.WEAK if category is Category.UNKNOWN else category


#: The group of a DHE ServerKeyExchange whose parameters are no Diffie-Hellman group.
DHE_INVALID = "DHE-not-a-group"


def dhe_classification(name: str) -> Optional[Classification]:
    """The category of a measured DHE prime (``DHE-<bits>``), by its size, as the RFC 7919
    groups are graded: NIST SP 800-131A Rev. 2 disallows FFC below 2048 bits (Logjam breaks
    1024, RFC 7919 1), so 1024 or less is insecure, below 2048 weak, 2048 acceptable (like
    ffdhe2048) and 3072 or more recommended; parameters that are no group (:data:`DHE_INVALID`)
    insecure. ``None`` for any other group name."""
    if name == DHE_INVALID:
        return Classification(Category.INSECURE)
    if not name.startswith("DHE-") or not name[4:].isdigit():
        return None
    bits = int(name[4:])
    if bits <= 1024:
        category = Category.INSECURE
    elif bits < 2048:
        category = Category.WEAK
    elif bits < 3072:
        category = Category.ACCEPTABLE
    else:
        category = Category.RECOMMENDED
    return Classification(category)


def _class(key: str, algorithms: List[AlgorithmAssessment], policy: Policy) -> ClassAssessment:
    worst = worst_category([_scored_category(entry.category) for entry in algorithms])
    return ClassAssessment(
        key=key,
        label=class_label(key),
        algorithms=algorithms,
        worst_category=worst,
        score=policy.category_score(worst) if worst is not None else None,
        preferred=algorithms[0].name if algorithms else None,
    )


def _revoked(chain: CertificateChain) -> bool:
    """Whether an authenticated OCSP or CRL answer -- fetched or stapled -- put the leaf's
    serial as revoked."""
    revocation = chain.revocation
    return chain.stapled_ocsp == "revoked" or (
        revocation is not None and "revoked" in (revocation.ocsp, revocation.crl))


def revoked_intermediates(chain: CertificateChain) -> List[str]:
    """The subjects of the presented intermediates an authenticated OCSP or CRL answer of
    their issuer put as revoked: a revoked CA revokes all it issued (RFC 5280 6.3)."""
    return [status.subject for status in chain.intermediate_revocations
            if "revoked" in (status.ocsp, status.crl)]


def _translator(t: Optional[Translator]) -> Translator:
    """The run's translator, or English for callers that have no language in hand."""
    return t if t is not None else Translator(DEFAULT_LANGUAGE, MESSAGES)


#: Key types the certificate rules know how to size. Anything else (an OID the parser
#: does not name) is "not recognised" and never passes as recommended.
_SIZED_KEY_TYPES = frozenset({"RSA", "RSA-PSS", "EC", "DSA", "Ed25519", "Ed448",
                              "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"})
#: Key types whose name fixes the size: nothing to measure (EdDSA, ML-DSA's parameter sets).
_FIXED_SIZE_KEY_TYPES = frozenset({"Ed25519", "Ed448", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"})

#: DANE certificate usages (RFC 6698 2.1.1): DANE-TA(2) pins a trust anchor, DANE-EE(3)
#: pins the server's own key.
_DANE_TA, _DANE_EE = 2, 3


def _key_problems(cert: CertificateInfo, tr: Translator) -> List[Tuple[Category, str]]:
    """What is wrong with a certificate's key, against NIST SP 800-131A Rev. 2 table 2:
    RSA/DSA below 2048 bits and EC below 224 are disallowed for signature generation
    (insecure); P-224 (112 bits) is still allowed but below the 128 bits of P-256 (weak);
    DSA is gone from FIPS 186-5 and from TLS 1.3 altogether (insecure at any size). A key
    the parser cannot name or size is not recognised (weak): unknown is never safe."""
    problems: List[Tuple[Category, str]] = []
    bits = cert.key_bits or 0
    if not cert.key_type:
        pass  # the record carries no key at all (the parser always names one): nothing to judge
    elif cert.key_type not in _SIZED_KEY_TYPES or (
            cert.key_type not in _FIXED_SIZE_KEY_TYPES and cert.key_bits is None):
        problems.append((Category.WEAK, tr("rep.certnote.unknown_key", kind=cert.key_type or "?")))
    elif cert.key_type in ("RSA", "RSA-PSS") and bits < 2048:
        problems.append((Category.INSECURE, tr("rep.certnote.rsa_small", bits=bits)))
    elif cert.key_type == "EC" and bits < 224:
        problems.append((Category.INSECURE, tr("rep.certnote.ec_small", bits=bits)))
    elif cert.key_type == "EC" and bits < 256:
        problems.append((Category.WEAK, tr("rep.certnote.ec_small", bits=bits)))
    elif cert.key_type == "DSA":
        problems.append((Category.INSECURE, tr("rep.certnote.dsa", bits=bits)))
    if cert.roca_vulnerable:
        problems.append((Category.INSECURE, tr("rep.certnote.roca")))
    if forgeable_exponent(cert):
        # e=1 signs nothing (anyone forges a signature of it), an even e is no RSA key: the
        # certificate's key authenticates nobody.
        problems.append((Category.INSECURE,
                         tr("rep.certnote.rsa_exponent", exponent=cert.rsa_exponent)))
    return problems


def forgeable_exponent(cert: CertificateInfo) -> bool:
    """Whether a certificate's RSA public exponent is no RSA key: 1 or below, or even."""
    exponent = cert.rsa_exponent
    return exponent is not None and (exponent <= 1 or exponent % 2 == 0)


def small_exponent(cert: CertificateInfo) -> bool:
    """Whether a valid RSA exponent is outside FIPS 186-5 A.1.1 (odd, 2^16 < e < 2^256)."""
    exponent = cert.rsa_exponent
    return (exponent is not None and not forgeable_exponent(cert)
            and not 2 ** 16 < exponent < 2 ** 256)


#: Signature names (as the parser spells them, lower-cased) that are recognised and
#: approved: anything with SHA-2 or an EdDSA scheme.
_APPROVED_SIGNATURE = ("sha224", "sha256", "sha384", "sha512", "ed25519", "ed448", "ml-dsa-")


#: Hashes no certificate signature may use, as the parser spells them (lower-cased).
_BROKEN_SIGNATURE_HASHES = ("sha1", "md5", "md4", "md2")


def _signature_problems(cert: CertificateInfo, tr: Translator) -> List[Tuple[Category, str]]:
    """SHA-1 and MD5 signatures are disallowed for signature generation (NIST SP 800-131A
    Rev. 2 table 8; SHA-1 chosen-prefix collisions are practical) -- insecure, whichever
    padding carries them, RSASSA-PSS included. MD2 and MD4, older and weaker than MD5 (RFC
    6149, RFC 6150 retire both), are insecure too. A signature the parser does not recognise
    (a dotted OID, an unknown PSS hash) is weak: unknown is never safe."""
    algorithm = cert.signature_algorithm.lower()
    if any(broken in algorithm for broken in _BROKEN_SIGNATURE_HASHES):
        return [(Category.INSECURE, tr("rep.certnote.weak_signature"))]
    # Empty means the record carries no signature name at all (the parser always writes
    # one): nothing to judge, rather than something judged and not recognised.
    if algorithm and not any(name in algorithm for name in _APPROVED_SIGNATURE):
        return [(Category.WEAK, tr("rep.certnote.unknown_signature",
                                   algorithm=cert.signature_algorithm or "?"))]
    return []


def dane_authenticates(result: EndpointResult) -> Tuple[bool, bool]:
    """``(by_key, by_anchor)``: whether a DNSSEC-validated TLSA record the chain satisfies
    authenticates this MX on its own terms. DANE-EE(3) authenticates the server's key --
    the sender checks neither name, nor dates, nor chain (RFC 7671 5.1, RFC 7672 3.1.1);
    DANE-TA(2) supplies the trust anchor, so only "no trusted root" stops mattering (the
    name is still checked, RFC 7672 3.1.2). Only on the SMTP relay port, where DANE for
    SMTP applies."""
    dane = result.dane
    if result.port != 25 or dane is None or dane.dnssec_validated is not True or not dane.matches:
        return False, False
    return _DANE_EE in dane.matched_usages, _DANE_TA in dane.matched_usages


def no_server_eku(leaf: CertificateInfo) -> bool:
    """Whether a leaf's ExtendedKeyUsage leaves out server authentication: RFC 5280 4.2.1.12,
    the certificate MUST only be used for the purposes listed, so a validating client does
    not accept it from a server at all."""
    return bool(leaf.extended_key_usages) and not {"serverAuth", "anyExtendedKeyUsage"} & set(
        leaf.extended_key_usages)


def authenticates_no_server(leaf: CertificateInfo) -> bool:
    """Whether a leaf cannot authenticate a TLS server whatever its chain: an EKU without
    server authentication, a KeyUsage that allows neither signing the handshake nor
    receiving a premaster (RFC 5280 4.2.1.3, RFC 8446 4.4.2.2), or an RSA key anyone signs as
    (:func:`forgeable_exponent`). What the MTA-STS policy certificate is held to, beside its
    name, dates and chain (R8-02)."""
    usages = leaf.key_usages
    return (no_server_eku(leaf) or forgeable_exponent(leaf) or (
        usages is not None and not {"digitalSignature", "keyEncipherment"} & set(usages)))


def _key_usage_problem(result: EndpointResult) -> Optional[str]:
    """The note key of a leaf whose KeyUsage forbids what this service's handshakes do with
    the key (A-06), or ``None``.

    With the extension present (absent means unrestricted, RFC 5280 4.2.1.3), a key may only
    be used as its bits say. TLS 1.3 and every (EC)DHE suite sign the handshake with it, and
    RFC 8446 4.4.2.2 requires ``digitalSignature`` ("If the KeyUsage extension is present,
    the digitalSignature bit MUST be set"); the RSA key-transport suites (``TLS_RSA_WITH_*``)
    encrypt the premaster to it, which takes ``keyEncipherment`` (RFC 5246 7.4.2 and RFC
    5280 4.2.1.3). The certificate is judged by what the service negotiates: missing
    ``digitalSignature`` breaks every signed handshake -- what clients use today -- and a
    service with only RSA key transport is broken by a missing ``keyEncipherment``.
    """
    chain = result.certificate
    assert chain is not None and chain.leaf is not None
    usages = chain.leaf.key_usages
    if usages is None:
        return None
    names = [suite.name for suite in result.cipher_suites]
    signed = any(support.id == "tls1_3" and support.supported for support in result.protocols) \
        or any("DHE_" in name or name.startswith("TLS_AES_") or name.startswith("TLS_CHACHA20_")
               for name in names)
    if signed and "digitalSignature" not in usages:
        return "rep.certnote.key_usage_no_signature"
    key_transport = any(name.startswith("TLS_RSA_WITH_") for name in names)
    if not signed and key_transport and "keyEncipherment" not in usages:
        return "rep.certnote.key_usage_no_encipherment"
    return None


def _certificate_assessment(
    result: EndpointResult, t: Optional[Translator],
) -> Tuple[List[Tuple[Category, str]], bool]:
    """The leaf's defects (category, note) and whether the certificate fails to
    authenticate the server (the ``certificate_invalid`` cap): a name that does not match,
    an expired, not-yet-valid or revoked leaf, a chain that does not reach a trusted root
    (a self-signed leaf the trust store does not hold included), an EKU that forbids
    server authentication, or a KeyUsage that forbids the handshakes it serves. A
    DNSSEC-validated DANE match relaxes what DANE replaces."""
    chain = result.certificate
    assert chain is not None and chain.leaf is not None
    tr = _translator(t)
    leaf = chain.leaf
    by_key, by_anchor = dane_authenticates(result)
    problems = _key_problems(leaf, tr) + _signature_problems(leaf, tr)
    invalid = False
    if no_server_eku(leaf):
        problems.append((Category.WEAK, tr("rep.certnote.no_serverauth")))
        invalid = not by_key
    key_usage = _key_usage_problem(result)
    if key_usage is not None:
        problems.append((Category.WEAK, tr(key_usage)))
        invalid = invalid or not by_key
    if leaf.is_ca:
        problems.append((Category.WEAK, tr("rep.certnote.leaf_is_ca")))
    if _revoked(chain):
        problems.append((Category.INSECURE, tr("rep.certnote.revoked")))
        invalid = True
    if chain.hostname_matches is False and not by_key:
        problems.append((Category.WEAK, tr("rep.certnote.hostname_mismatch")))
        invalid = True
    untrusted = chain.trust in (TrustStatus.UNTRUSTED, TrustStatus.SELF_SIGNED)
    if leaf.is_self_signed and not by_key:
        problems.append((Category.WEAK, tr("rep.certnote.self_signed")))
    if untrusted and not (by_key or by_anchor):
        problems.append((Category.WEAK, tr("rep.certnote.untrusted")))
        invalid = True
    if chain.trust is TrustStatus.UNVERIFIABLE and not (by_key or by_anchor):
        problems.append((Category.WEAK, tr("rep.certnote.trust_unverifiable")))
    now = time.time()
    if (leaf.is_expired(now) or leaf.is_not_yet_valid(now) or chain.trust in (
            TrustStatus.EXPIRED, TrustStatus.NOT_YET_VALID)) and not by_key:
        problems.append((Category.INSECURE, tr("rep.certnote.expired")))
        invalid = True
    if chain.signatures_valid is False and not by_key:
        # A presented link whose signature does not verify against the next certificate: no
        # root is needed to see it, so it counts with --no-trust too -- a client that
        # validates rejects the chain (RFC 5280 6.1.3 (a)(1)).
        problems.append((Category.INSECURE, tr("rep.certnote.bad_signature")))
        invalid = True
    for subject in revoked_intermediates(chain):
        # The issuer of the leaf (or one above it) is revoked: no validating client builds a
        # path through it -- unless DANE-EE pins the leaf's own key, which needs no chain.
        if by_key:
            continue
        problems.append((Category.INSECURE, tr(
            "rep.certnote.intermediate", subject=subject or tr("rep.val.unnamed"),
            problem=tr("rep.certnote.revoked"))))
        invalid = True
    for cert in chain.certificates[1:]:
        # A chain is only as strong as its weakest link: whoever factors a 1024-bit
        # intermediate, or forges a SHA-1 signature by it, issues for any name. A root's own
        # key and signature are a trust-anchor matter (and DANE-EE needs no chain at all).
        if cert.is_self_signed or by_key:
            continue
        for category, note in _key_problems(cert, tr) + _signature_problems(cert, tr):
            problems.append((category, tr("rep.certnote.intermediate",
                                          subject=cert.subject or tr("rep.val.unnamed"),
                                          problem=note)))
    return problems, invalid


#: The error :func:`pki.certificates.build_certificate_chain` gives a chain it could not read.
_UNREADABLE_PREFIX = "cannot parse certificate"


def unreadable_certificate(chain: Optional[CertificateChain]) -> bool:
    """Whether the service presented a chain this tool could not read: no client can
    authenticate the server with it, so it is judged as an invalid certificate -- never left
    out of the grade, never better than a readable bad one (R4-01)."""
    return (chain is not None and chain.leaf is None
            and (chain.error or "").startswith(_UNREADABLE_PREFIX))


def certificate_rank(result: EndpointResult) -> Tuple[int, int]:
    """How bad the service's certificate is, as a sortable pair: whether it fails to
    authenticate the server, then its worst category. The scanner keeps the worst of the
    chains a service serves (one per key family). An unreadable chain is the worst there is;
    one that was not obtained is not judged here."""
    if unreadable_certificate(result.certificate):
        return 1, CATEGORY_ORDER.index(Category.INSECURE)
    if result.certificate is None or result.certificate.leaf is None:
        return 0, 0
    problems, invalid = _certificate_assessment(result, None)
    category = worst_category([entry for entry, _ in problems]) or Category.RECOMMENDED
    return int(invalid), CATEGORY_ORDER.index(category)


def _certificate_class(
    result: EndpointResult, policy: Policy, t: Optional[Translator] = None,
) -> ClassAssessment:
    chain = result.certificate
    if chain is not None and unreadable_certificate(chain):
        unreadable = AlgorithmAssessment(
            name=_translator(t)("rep.certnote.unreadable_name"), category=Category.INSECURE,
            notes=_translator(t)("rep.certnote.unreadable", error=chain.error or ""),
            score=policy.category_score(Category.INSECURE))
        return ClassAssessment(
            key="certificate", label=class_label("certificate"), algorithms=[unreadable],
            worst_category=Category.INSECURE, score=unreadable.score, preferred=unreadable.name)
    if chain is None or chain.leaf is None:
        return ClassAssessment(key="certificate", label=class_label("certificate"))
    leaf = chain.leaf
    problems, _invalid = _certificate_assessment(result, t)
    category = worst_category([entry for entry, _ in problems]) or Category.RECOMMENDED
    entry = AlgorithmAssessment(
        name=leaf.subject or "certificate",
        category=category,
        notes="; ".join(note for _, note in problems),
        score=policy.category_score(category),
    )
    return ClassAssessment(
        key="certificate",
        label=class_label("certificate"),
        algorithms=[entry],
        worst_category=category,
        score=policy.category_score(category),
        preferred=entry.name,
    )


#: The SHA-1 signature schemes (TLS 1.2's default when a client sends no list, RFC 5246
#: 7.4.1.4.1).
_SHA1_SCHEMES = frozenset({"rsa_pkcs1_sha1", "ecdsa_sha1"})


def sha1_on_request(result: EndpointResult) -> bool:
    """Whether the service signs with SHA-1 only for a client that offers nothing else: it
    accepted a SHA-1 scheme offered alone, for the usual offer (SHA-2 first) it chose another,
    and offered each SHA-2 scheme it accepts next to SHA-1 it never chose SHA-1
    (``tls12_sha1_preferred_over``, R3-02). Unknown (``tls12_signature_choice`` not measured) is
    not this: the SHA-1 it accepted is then judged as offered, as it always was."""
    choice = result.tls12_signature_choice
    return (choice is not None and choice not in _SHA1_SCHEMES
            and result.tls12_sha1_preferred_over is None
            and bool(_SHA1_SCHEMES & set(result.signature_algorithms)))


#: The PKCS#1 v1.5 schemes with SHA-2: TLS 1.2 only (RFC 8446 4.2.3 keeps them out of TLS 1.3's
#: CertificateVerify), and what an older client offers first.
_PKCS1_SHA2_SCHEMES = frozenset({"rsa_pkcs1_sha256", "rsa_pkcs1_sha384", "rsa_pkcs1_sha512"})


def _pkcs1_on_request(result: EndpointResult, scheme: str) -> bool:
    """Whether ``scheme`` is a TLS 1.2 PKCS#1 v1.5 SHA-2 signature the server uses only when the
    client asks for it: for a current client's offer (ECDSA, then RSA-PSS, then PKCS#1) it chose
    another. In TLS 1.2 the server signs with what the client lists, so accepting PKCS#1 from a
    client that offers nothing better is not its preference, and is not scored -- like SHA-1
    on request, but with nothing to report (PKCS#1 with SHA-2 is not broken)."""
    choice = result.tls12_signature_choice
    return scheme in _PKCS1_SHA2_SCHEMES and choice is not None and choice != scheme


def _sha1_on_request(scheme: str, note: str) -> AlgorithmAssessment:
    """A SHA-1 scheme the server only uses when asked for it alone: listed, not scored (it is
    the finding ``signature-sha1-on-request``, of low severity, with no cap)."""
    return AlgorithmAssessment(name=scheme, category=Category.INFORMATIONAL,
                               notes=note, score=None)


def _classify(
    result: EndpointResult, policy: Policy, t: Optional[Translator] = None,
) -> List[ClassAssessment]:
    protocols = [
        _algorithm(support.name, policy.classify_protocol(support.id), policy)
        for support in result.protocols
        if support.supported
    ]
    ciphers = [
        _algorithm(suite.name, policy.classify_cipher(suite.name), policy)
        for suite in result.cipher_suites
    ]
    groups = [
        _algorithm(group.name, dhe_classification(group.name) or policy.classify_group(group.name),
                   policy)
        for group in result.groups
    ]
    signatures = [
        _sha1_on_request(scheme, _translator(t)("rep.signote.sha1_on_request"))
        if scheme in _SHA1_SCHEMES and sha1_on_request(result)
        else _sha1_on_request(scheme, _translator(t)("rep.signote.pkcs1_on_request"))
        if _pkcs1_on_request(result, scheme)
        else _algorithm(scheme, policy.classify_signature(scheme), policy)
        for scheme in result.signature_algorithms
    ]
    if result.tls12_sha1_preferred_over is not None:
        for entry in signatures:
            if entry.name in _SHA1_SCHEMES:
                entry.notes = "; ".join(note for note in (entry.notes, _translator(t)(
                    "rep.signote.sha1_preferred", over=result.tls12_sha1_preferred_over))
                    if note)
    return [
        _class("protocol", protocols, policy),
        _class("cipher", ciphers, policy),
        _class("group", groups, policy),
        _class("signature", signatures, policy),
        _certificate_class(result, policy, t),
    ]


def _score(classes: List[ClassAssessment], policy: Policy) -> ScoreBreakdown:
    class_scores: Dict[str, Optional[int]] = {}
    class_weights: Dict[str, int] = {}
    weighted_sum = 0
    total_weight = 0
    for assessment in classes:
        weight = policy.class_weight(assessment.key)
        class_scores[assessment.key] = assessment.score
        class_weights[assessment.key] = weight
        if assessment.score is not None and weight > 0:
            weighted_sum += assessment.score * weight
            total_weight += weight
    base = round(weighted_sum / total_weight) if total_weight else 0
    return ScoreBreakdown(
        class_scores=class_scores,
        class_weights=class_weights,
        total_weight=total_weight,
        base_score=base,
        final_score=base,
    )


def _caps(result: EndpointResult, classes: List[ClassAssessment], policy: Policy) -> List[str]:
    available = policy.grade_caps()
    supported = {support.id for support in result.protocols if support.supported}
    any_insecure = any(
        entry.category is Category.INSECURE for cls in classes for entry in cls.algorithms
    )
    checks = [
        ("any_insecure_offered", any_insecure),
        ("sslv2_supported", "ssl2" in supported),
        ("sslv3_supported", "ssl3" in supported),
        ("no_tls12_or_higher", not ({"tls1_2", "tls1_3"} & supported)),
        ("weak_protocol_supported", bool({"tls1_0", "tls1_1"} & supported)),
    ]
    leaf = result.certificate.leaf if result.certificate is not None else None
    if unreadable_certificate(result.certificate):
        checks.append(("certificate_invalid", True))
    if leaf is not None:
        _problems, invalid = _certificate_assessment(result, None)
        checks.append(("certificate_invalid", invalid))
        checks.append(("self_signed", leaf.is_self_signed and not dane_authenticates(result)[0]))
    checks.append(("any_critical_vulnerability",
                   _serious_vulnerability(result, Severity.CRITICAL)))
    checks.append(("any_high_vulnerability",
                   _serious_vulnerability(result, Severity.CRITICAL, Severity.HIGH)))
    return [name for name, condition in checks if condition and name in available]


def _serious_vulnerability(result: EndpointResult, *severities: Severity) -> bool:
    """Whether a vulnerability of these severities was established against THIS service.

    Confirmed by an active probe, observed in the offer, or matched on a version whose
    distribution package revision was checked: those count. An undetermined match ("the
    version is in range, the build may carry the fix") and one about the client side or a
    local attacker do not -- the report says so next to each, and a grade capped for them
    would contradict it (:attr:`~.models.VulnerabilityMatch.counts_against_the_server`).
    """
    return any(match.severity in severities and match.counts_against_the_server
               for match in result.vulnerabilities)


def _verdict(classes: List[ClassAssessment]) -> Verdict:
    worst = worst_category(
        [cls.worst_category for cls in classes if cls.worst_category is not None]
    )
    if worst is None:
        return Verdict.UNKNOWN
    return _VERDICT_FOR_CATEGORY[worst]


#: Verdicts from best to worst, for "never better than" comparisons.
_VERDICT_ORDER = (Verdict.SECURE, Verdict.ACCEPTABLE, Verdict.UNKNOWN, Verdict.ERROR,
                  Verdict.WEAK, Verdict.INSECURE)


def worse_verdict(first: Verdict, second: Verdict) -> Verdict:
    """The graver of two verdicts (secure < acceptable < unknown < error < weak < insecure)."""
    return first if _VERDICT_ORDER.index(first) >= _VERDICT_ORDER.index(second) else second


def target_verdict(result: MailTargetResult) -> Verdict:
    """A domain's (or a pinned target's) verdict: the worst of its services' verdicts and of
    its own findings -- a HIGH or CRITICAL domain finding (SPF that lets anybody send as the
    domain, DNSSEC that makes it unreachable, client provisioning in the clear) makes it
    insecure, whatever its exchangers score. With no service, ERROR when its lookup failed
    and UNKNOWN otherwise (a null MX: it takes no mail). A target not scanned whole (its own
    error: lookups without an answer, SRV services not scanned, checks not finished) reads at
    best UNKNOWN, as a service measured in part does: what was not checked could have made it
    insecure (R4-05 of mail-BC)."""
    if result.endpoints:
        verdict = Verdict.SECURE
        for endpoint in result.endpoints:
            verdict = worse_verdict(verdict, endpoint.verdict)
        if result.error:
            verdict = worse_verdict(verdict, Verdict.UNKNOWN)
    else:
        verdict = Verdict.ERROR if result.error else Verdict.UNKNOWN
    if any(finding.severity in (Severity.CRITICAL, Severity.HIGH) for finding in result.findings):
        verdict = Verdict.INSECURE
    return verdict


def grade_ceiling(policy: Policy, grade: str) -> int:
    """The highest score a grade can stand for: one below the next better grade's minimum
    (100 for the top grade). A score capped to F cannot read 80."""
    ladder = policy.grade_ladder
    index = ladder.index(grade) if grade in ladder else len(ladder) - 1
    if index == 0:
        return 100
    return max(0, policy.grade_minimum(ladder[index - 1]) - 1)


def _findings(classes: List[ClassAssessment], t: Optional[Translator]) -> List[Finding]:
    findings: List[Finding] = []
    for cls in classes:
        for bad in (Category.INSECURE, Category.WEAK, Category.UNKNOWN):
            names = [entry.name for entry in cls.algorithms if entry.category is bad]
            if names:
                severity = Severity.HIGH if bad is Category.INSECURE else Severity.MEDIUM
                findings.append(make_finding(
                    t, f"{cls.key}-{bad.value}", severity, items=names, names=", ".join(names)))
    return findings


def _caa_forbids(records: List[CaaRecord], tag: str) -> bool:
    """Whether a CAA property forbids issuance outright: at least one record of ``tag`` and
    every one names an empty issuer. An empty ``issue``/``issuewild`` value authorises no CA
    at all (RFC 8659 4.2), so a certificate that exists anyway was issued against the policy.
    The issuer domain is the text before any ``;`` parameters."""
    relevant = [record for record in records if record.tag.lower() == tag]
    return bool(relevant) and all(not record.value.split(";", 1)[0].strip() for record in relevant)


def _caa_findings(
    caa: Optional[CaaInfo], chain: Optional[CertificateChain], t: Optional[Translator] = None,
) -> List[Finding]:
    """Findings from the mail host's CAA policy, cross-referenced with the served certificate.

    A policy that is not DNSSEC-authentic is spoofable and only worth a note. An authentic
    policy that forbids issuing the very certificate being served is an unambiguous anomaly --
    mis-issuance, or a policy tightened after the certificate was issued -- and needs no
    CA-identity table (see :func:`_caa_forbids`), so it is reported without the false
    positives that matching an issuer against a CAA identifier would incur.
    """
    if caa is not None and caa.error is not None:
        # The CAA lookup got no answer: whether a policy governs the issuer is not known --
        # not "no CAA" (R4-02 of mail-BC). Said, and recorded as not measured (scanner).
        return [make_finding(t, "CAA-LOOKUP-FAILED", Severity.INFO,
                             error=_reason(caa.error, t))]
    if caa is None or not caa.records:
        return []
    if caa.dnssec_validated is False:
        return [make_finding(t, "CAA-NOT-DNSSEC", Severity.LOW)]
    leaf = chain.certificates[0] if chain and chain.certificates else None
    if caa.dnssec_validated is not True or leaf is None:
        return []
    if any(name.startswith("*.") for name in leaf.sans):
        has_issuewild = any(record.tag.lower() == "issuewild" for record in caa.records)
        # Wildcards are governed by issuewild when present, otherwise by issue (RFC 8659 4.3).
        forbidden = _caa_forbids(caa.records, "issuewild") or (
            not has_issuewild and _caa_forbids(caa.records, "issue"))
        if forbidden:
            return [make_finding(t, "CAA-FORBIDS-WILDCARD", Severity.HIGH)]
    elif _caa_forbids(caa.records, "issue"):
        return [make_finding(t, "CAA-FORBIDS-ISSUANCE", Severity.HIGH)]
    return []


def _stapling_findings(result: EndpointResult, t: Optional[Translator] = None) -> List[Finding]:
    """Findings about the service's OCSP stapling: a stapled response that does not validate,
    or a must-staple certificate the server serves without actually stapling one."""
    findings: List[Finding] = []
    chain = result.certificate
    leaf = chain.leaf if chain is not None else None
    stapled = result.features.ocsp_stapling if result.features is not None else None
    if chain is not None and chain.stapled_ocsp == "invalid":
        findings.append(make_finding(t, "OCSP-STAPLE-INVALID", Severity.MEDIUM))
    if leaf is not None and leaf.ocsp_must_staple and stapled is False:
        findings.append(make_finding(t, "OCSP-MUST-STAPLE-VIOLATED", Severity.HIGH))
    return findings


#: The handshake features that raise a finding when definitely absent: attribute -> (id,
#: severity). Each fires only on a definite ``False`` -- never on ``None`` (not measured).
_FEATURE_FINDINGS: Tuple[Tuple[str, str, Severity], ...] = (
    ("secure_renegotiation", "TLS-INSECURE-RENEGOTIATION", Severity.MEDIUM),
    ("extended_master_secret", "TLS-NO-EXTENDED-MASTER-SECRET", Severity.LOW),
    ("encrypt_then_mac", "TLS-NO-ENCRYPT-THEN-MAC", Severity.LOW),
    ("fallback_scsv", "TLS-NO-FALLBACK-SCSV", Severity.LOW),
    ("downgrade_sentinel", "TLS-NO-DOWNGRADE-SENTINEL", Severity.LOW),
    ("enforces_cipher_preference", "TLS-NO-CIPHER-PREFERENCE", Severity.LOW),
    ("grease_tolerant", "TLS-GREASE-INTOLERANT", Severity.LOW),
)


def _feature_findings(
    features: Optional[TlsFeatures], t: Optional[Translator] = None,
) -> List[Finding]:
    """Findings from the handshake-level features: missing hardening, or TLS compression.

    Each fires only on a definite ``False``/``ENABLED`` -- never on ``None`` (not measured)
    -- so "we did not establish it" is never reported as "the server lacks it".
    """
    if features is None:
        return []
    findings: List[Finding] = []
    for attribute, finding_id, severity in _FEATURE_FINDINGS:
        if getattr(features, attribute) is False:
            findings.append(make_finding(t, finding_id, severity))
    if features.compression is TlsCompressionStatus.ENABLED:
        findings.append(make_finding(t, "TLS-COMPRESSION", Severity.HIGH))
    if features.early_data:
        findings.append(make_finding(t, "TLS-0RTT-ENABLED", Severity.LOW))
    return findings


def _cleartext_auth_findings(
    result: EndpointResult, t: Optional[Translator] = None,
) -> List[Finding]:
    """Findings on credential-bearing authentication offered before STARTTLS.

    Only a STARTTLS port has a cleartext phase to read this from (an implicit-TLS one
    advertises everything already inside TLS), and reaching this point means STARTTLS was
    negotiated, so the capabilities are the ones a client sees *before* encryption. Each
    protocol signals cleartext auth differently: SMTP by advertising ``AUTH`` (RFC 3207,
    RFC 8314); IMAP by *not* advertising ``LOGINDISABLED`` (RFC 2595, so ``LOGIN`` is
    accepted); POP3 by offering ``USER`` or ``SASL`` before ``STLS``.
    """
    if result.implicit_tls is not False:
        return []
    capabilities = result.capabilities
    # A SASL mechanism that is not EXTERNAL authenticates with something a client types (or a
    # hash of it): offered before TLS, it can be used before TLS. EXTERNAL rides on a client
    # certificate or the connection itself and carries no password (RFC 4422 appendix A).
    password_sasl = [mech for mech in result.auth_mechanisms if mech != "EXTERNAL"]
    if result.protocol == "smtp" and any(
            cap == "AUTH" or cap.startswith("AUTH=") for cap in capabilities):
        # The legacy "AUTH=LOGIN PLAIN" keyword (pre-RFC 4954 clients) offers AUTH too.
        return [make_finding(t, "SMTP-AUTH-CLEARTEXT", Severity.MEDIUM)]
    if result.protocol == "imap" and ("LOGINDISABLED" not in capabilities or password_sasl):
        # LOGINDISABLED only disables the LOGIN command (RFC 3501 6.2.3); an AUTH=PLAIN
        # advertised beside it still takes the password in the clear (RFC 4616 4).
        return [make_finding(t, "IMAP-CLEARTEXT-LOGIN", Severity.MEDIUM)]
    if result.protocol == "pop3" and ("USER" in capabilities or password_sasl):
        # A bare "SASL" line with no mechanism (Dovecot's default before STLS) offers none
        # (RFC 2449 6.9): it is not authentication on offer.
        return [make_finding(t, "POP3-CLEARTEXT-LOGIN", Severity.MEDIUM)]
    if result.protocol == "managesieve" and password_sasl:
        return [make_finding(t, "MANAGESIEVE-CLEARTEXT-AUTH", Severity.MEDIUM)]
    return []


#: The RFC 7672 3.1.3 "SHOULD NOT" certificate usages for SMTP DANE: PKIX-TA(0), PKIX-EE(1).
_DANE_PKIX_USAGES = frozenset({0, 1})


def _dane_findings(
    dane: Optional[DaneInfo], port: int, t: Optional[Translator] = None,
) -> List[Finding]:
    """Findings from the DANE/TLSA result on a mail exchanger: a pin that the served
    certificate violates, one that is not DNSSEC-authenticated (so it cannot be trusted),
    or -- on the SMTP port -- a PKIX certificate usage RFC 7672 tells senders not to use."""
    if dane is not None and dane.error is not None:
        # The TLSA lookup got no answer: whether a pin is published is not known -- neither
        # "no DANE" nor a pin to check (R4-04). Said, and recorded as not measured (scanner).
        return [make_finding(t, "DANE-LOOKUP-FAILED", Severity.INFO,
                             error=_reason(dane.error, t))]
    if dane is None or not dane.records:
        return []
    findings: List[Finding] = []
    if dane.matches is False:
        findings.append(make_finding(t, "DANE-MISMATCH", Severity.HIGH))
    if dane.dnssec_validated is False:
        findings.append(make_finding(t, "DANE-NOT-DNSSEC", Severity.MEDIUM))
    elif dane.dnssec_validated is None:
        findings.append(make_finding(t, "DANE-UNVERIFIED", Severity.INFO))
    if port == 25 and any(record.usage in _DANE_PKIX_USAGES for record in dane.records):
        findings.append(make_finding(t, "DANE-TLSA-PKIX-USAGE", Severity.LOW))
    if any(record.matching == 0 for record in dane.records):
        findings.append(make_finding(t, "DANE-TLSA-FULL-MATCH", Severity.INFO))
    return findings


_EXPIRY_WARNING_DAYS = 21


def _reason(error: str, t: Optional[Translator]) -> str:
    """The tool's own reasons in ``error`` said in ``t``'s language (rule 56); the rest --
    the system's words, a server's reply -- as it came."""
    from .domain_findings import reason_text  # it reaches the network modules: not at import

    return reason_text(error, t)


def _revocation_findings(result: EndpointResult, t: Optional[Translator] = None,
                         ) -> List[Finding]:
    """CERT-REVOKED for each certificate of the graded chain an authenticated answer put as
    revoked -- the leaf (fetched or stapled) and every intermediate -- and
    CERT-REVOCATION-UNKNOWN for each one asked whose status no source settled (no answer, an
    error or ``unknown``, a CRL that does not cover it, the issuer not at hand), with why.
    Under DANE-EE the chain is not used, so only the leaf counts. The grade already falls to
    F through the certificate class and the invalid-certificate cap; this names which."""
    chain = result.certificate
    if chain is None or chain.leaf is None:
        return []
    tr = _translator(t)
    by_key, _by_anchor = dane_authenticates(result)
    named = [(chain.leaf.subject, chain.revocation)]
    if not by_key:
        named += [(status.subject, status) for status in chain.intermediate_revocations]
    findings = []
    if _revoked(chain):
        findings.append(make_finding(t, "CERT-REVOKED", Severity.HIGH,
                                     subject=chain.leaf.subject or tr("rep.val.unnamed")))
    for subject, status in named[1:]:
        if status is not None and "revoked" in (status.ocsp, status.crl):
            findings.append(make_finding(t, "CERT-REVOKED", Severity.HIGH,
                                         subject=subject or tr("rep.val.unnamed")))
    for index, (subject, status) in enumerate(named):
        if status is not None and not status.known() and not (
                index == 0 and chain.stapled_ocsp in ("good", "revoked")):
            findings.append(make_finding(
                t, "CERT-REVOCATION-UNKNOWN", Severity.LOW,
                subject=subject or tr("rep.val.unnamed"),
                reason=_reason(status.error, tr) if status.error else "-"))
    return findings


def _certificate_findings(
    chain: Optional[CertificateChain], t: Optional[Translator] = None,
) -> List[Finding]:
    """Findings about the served certificate that do not change the grade: a chain the tool had
    to complete via AIA (so it was served incomplete), or a still-valid certificate expiring
    soon (the operational heads-up before the already-expired grade cap kicks in)."""
    if chain is None:
        return []
    tr = _translator(t)
    findings: List[Finding] = []
    if chain.aia_completed:
        findings.append(make_finding(t, "CERT-INCOMPLETE-CHAIN", Severity.LOW))
    leaf = chain.leaf
    if leaf is not None:
        days = leaf.days_until_expiry(time.time())
        if days is not None and 0 <= days < _EXPIRY_WARNING_DAYS:
            findings.append(
                make_finding(t, "CERT-EXPIRING-SOON", Severity.LOW, count=days, days=days))
    # Every key of the chain but the anchors (self-signed, chosen by the client's store): an
    # intermediate's key signs the leaf, so it is as much the chain's as the leaf's (R8-04).
    small = [f"{cert.subject or tr('rep.val.unnamed')} (e={cert.rsa_exponent})"
             for index, cert in enumerate(chain.certificates)
             if small_exponent(cert) and (index == 0 or not cert.is_self_signed)]
    if small:
        findings.append(make_finding(t, "CERT-RSA-EXPONENT", Severity.LOW, items=small,
                                     certificates="; ".join(small)))
    for offset, cert in enumerate(chain.certificates[1:], start=1):
        # a chain is only as strong as its weakest link; the leaf is graded above, and a root's
        # own key/signature is a trust-anchor matter, so this checks the intermediates.
        if cert.is_self_signed:
            continue
        subject = cert.subject or tr("rep.val.unnamed")
        weak = []
        if cert.key_type == "RSA" and (cert.key_bits or 0) < 2048:
            weak.append(tr("rep.certnote.weak_rsa_key", bits=cert.key_bits or 0))
        if any(hash_name in cert.signature_algorithm.lower() for hash_name in ("sha1", "md5")):
            weak.append(tr("rep.certnote.sha1_signature"))
        if weak:
            findings.append(make_finding(
                t, "CERT-WEAK-INTERMEDIATE", Severity.MEDIUM,
                subject=subject, weak=", ".join(weak)))
        if cert.key_cert_sign is False:
            # KeyUsage is present and explicitly withholds keyCertSign, yet this CA signed the
            # certificate below it (RFC 5280 4.2.1.3): a strict validator rejects the path.
            findings.append(make_finding(
                t, "CERT-INTERMEDIATE-NO-KEYCERTSIGN", Severity.MEDIUM, subject=subject))
        following = sum(
            1 for below in chain.certificates[1:offset]
            if below.subject != below.issuer  # non-self-issued intermediates (RFC 5280 4.2.1.9)
        )
        if cert.path_length is not None and following > cert.path_length:
            findings.append(make_finding(
                t, "CERT-PATH-LENGTH-EXCEEDED", Severity.MEDIUM, count=following,
                subject=subject, limit=cert.path_length, following=following))
    return findings


def _other_chain_findings(result: EndpointResult, t: Optional[Translator] = None) -> List[Finding]:
    """What does not change the grade about the chains a service serves to clients of another
    key family: the graded chain is the worst, and one of the others may still be about to
    expire -- a sender that negotiates that family then fails on it (a heads-up for each,
    named by its leaf), or carry a weak intermediate the graded one does not."""
    findings: List[Finding] = []
    seen = {(finding.id, finding.description) for finding in result.findings}
    now = time.time()
    for name, chain in zip(result.other_certificates, result.other_certificate_chains):
        leaf = chain.leaf
        days = leaf.days_until_expiry(now) if leaf is not None else None
        if days is not None and 0 <= days < _EXPIRY_WARNING_DAYS:
            findings.append(make_finding(
                t, "CERT-OTHER-EXPIRING-SOON", Severity.LOW, count=days, days=days, chain=name))
        for finding in _certificate_findings(chain, t):
            if finding.id != "CERT-EXPIRING-SOON" and (
                    finding.id, finding.description) not in seen:
                seen.add((finding.id, finding.description))
                findings.append(finding)
    return findings


#: SASL mechanisms RFC 8314 deprecates: MD5-based, and they need reversibly-stored credentials.
_WEAK_SASL_MECHANISMS = frozenset({"CRAM-MD5", "DIGEST-MD5"})



def offered_sasl(result: EndpointResult) -> Set[str]:
    """Every SASL mechanism the service offers, before TLS or inside it (C-05): hiding
    CRAM-MD5 behind TLS does not stop a client from using it."""
    return set(result.auth_mechanisms) | set(result.tls_auth_mechanisms)


def _weak_sasl_findings(
    result: EndpointResult, t: Optional[Translator] = None,
) -> List[Finding]:
    """A finding when the service advertises a deprecated SASL mechanism (RFC 8314)."""
    weak = sorted(offered_sasl(result) & _WEAK_SASL_MECHANISMS)
    if not weak:
        return []
    return [make_finding(t, "WEAK-SASL-MECHANISM", Severity.LOW, names=", ".join(weak))]


def _sslv2_findings(result: EndpointResult, t: Optional[Translator] = None) -> List[Finding]:
    """An SSL 2.0 server offering export ciphers makes DROWN practical, not just possible."""
    if not result.sslv2_export_ciphers:
        return []
    return [make_finding(t, "SSLV2-EXPORT-CIPHERS", Severity.HIGH)]


def _finalise(result: EndpointResult, policy: Policy, t: Optional[Translator]) -> None:
    """Order the findings and vulnerabilities worst-first -- once, here, so every report
    shows them in the same order -- and derive the configuration block from them."""
    result.findings.sort(key=lambda finding: severity_rank(finding.severity))
    result.vulnerabilities.sort(key=lambda match: severity_rank(match.severity))
    result.recommendations = build_recommendations(result, policy, t)


def assess(result: EndpointResult, policy: Policy, t: Optional[Translator] = None) -> None:
    """Fill ``result`` with its grade, verdict, strength and findings, in place.

    ``t`` is the run's translator, for the remediation text of each finding (English when
    not given).
    """
    result.strength = compute_security_strength(result, policy.security_strength())

    if result.dane_downgrade:
        result.findings.append(make_finding(
            t, "DANE-TLS-UNAVAILABLE", Severity.HIGH, host=result.host, port=result.port))

    # The active probes (run inside scan_endpoint) append the vulnerabilities they CONFIRM --
    # Heartbleed, ROBOT, Logjam, insecure renegotiation, open relay, ... -- to
    # result.vulnerabilities before grading. evaluate() returns the ones derivable from the
    # handshake data and the greeting (DROWN, POODLE, RC4, a version in an affected range...);
    # the two sets never share an id (probe confirmation vs passive detection are disjoint by
    # construction, guarded by a test), so extend keeps both. Both are in hand BEFORE the grade
    # is computed: a confirmed critical vulnerability caps it (any_critical_vulnerability), so a
    # service with Heartbleed can never read A+.
    result.vulnerabilities.extend(
        vulnerabilities.evaluate(result, policy.vulnerabilities(), t))

    if not any(support.supported for support in result.protocols):
        if result.reachable and result.starttls_advertised is False:
            _cleartext_grade(result, policy)
            result.findings.append(make_finding(t, "NO-STARTTLS", Severity.HIGH))
        elif result.starttls_advertised and result.starttls_accepted is False:
            _cleartext_grade(result, policy)
            result.findings.append(make_finding(t, "STARTTLS-BROKEN", Severity.HIGH))
        else:
            result.verdict = Verdict.ERROR if not result.reachable else Verdict.UNKNOWN
        _mark_incomplete(result, t)
        _finalise(result, policy, t)
        return

    classes = _classify(result, policy, t)
    result.classes = classes
    breakdown = _score(classes, policy)
    grade = policy.grade_for(breakdown.base_score)
    caps = _caps(result, classes, policy)
    for name in caps:
        grade = policy.worse_grade(grade, policy.grade_caps()[name])
    breakdown.applied_caps = caps
    # The final score is the base held to what the final letter stands for: a service capped
    # to F does not keep the 80 of its weighted mean, so a fleet average built from these
    # numbers never reads better than the grades it averages.
    breakdown.final_score = min(breakdown.base_score, grade_ceiling(policy, grade))
    result.score = breakdown
    result.grade = grade
    result.verdict = _verdict(classes)
    # A confirmed HIGH vulnerability caps the grade at C (any_high_vulnerability) and the
    # verdict cannot then read better than weak: the report is listing something exploitable.
    if _serious_vulnerability(result, Severity.CRITICAL, Severity.HIGH):
        result.verdict = worse_verdict(result.verdict, Verdict.WEAK)
    # A grade cap can force F on an endpoint whose algorithm classes are only WEAK (or better):
    # an unauthenticated certificate (certificate_invalid), no modern TLS (no_tls12_or_higher)
    # or a confirmed critical vulnerability all cap to F without an insecure-category algorithm.
    # The verdict must not then read milder than the grade -- an F service is insecure, and the
    # machine-readable signal CI gates on (--fail-on-insecure) has to say so, matching the
    # F/INSECURE the cleartext paths hard-set.
    if grade == "F" and result.verdict in (Verdict.SECURE, Verdict.ACCEPTABLE, Verdict.WEAK):
        result.verdict = Verdict.INSECURE
    _mark_incomplete(result, t)
    result.findings.extend(_findings(classes, t))
    result.findings.extend(_caa_findings(result.caa, result.certificate, t))
    result.findings.extend(_stapling_findings(result, t))
    result.findings.extend(_feature_findings(result.features, t))
    result.findings.extend(_cleartext_auth_findings(result, t))
    result.findings.extend(_weak_sasl_findings(result, t))
    if sha1_on_request(result):
        result.findings.append(make_finding(
            t, "signature-sha1-on-request", Severity.LOW,
            schemes=", ".join(sorted(_SHA1_SCHEMES & set(result.signature_algorithms)))))
    if unreadable_certificate(result.certificate):
        assert result.certificate is not None
        result.findings.append(make_finding(
            t, "CERT-UNREADABLE", Severity.HIGH, error=result.certificate.error or ""))
    if (result.certificate is not None and result.certificate.signatures_valid is False
            and not dane_authenticates(result)[0]):
        result.findings.append(make_finding(t, "CERT-BAD-SIGNATURE", Severity.HIGH))
    result.findings.extend(_revocation_findings(result, t))
    result.findings.extend(_certificate_findings(result.certificate, t))
    if result.other_certificates:
        result.findings.append(make_finding(
            t, "CERT-OTHER-CHAINS", Severity.INFO, chains="; ".join(result.other_certificates)))
    result.findings.extend(_other_chain_findings(result, t))
    result.findings.extend(_dane_findings(result.dane, result.port, t))
    result.findings.extend(_sslv2_findings(result, t))
    _finalise(result, policy, t)


def unmeasured_reason(tr: Translator, endpoint: EndpointResult, item: str) -> str:
    """Why ``item`` of the service's ``unmeasured`` was not measured, in the reader's words:
    its own cause (:data:`budget.NOT_NETWORK`), or the network. The one place a cause becomes
    text -- every format and the inventory say it through here (R12)."""
    cause = endpoint.unmeasured_causes.get(item)
    return tr(f"rep.unmeasured_cause.{cause}") if cause else tr("rep.val.not_measured_network")


def unmeasured_label(tr: Translator, item: str) -> str:
    """The words for one unmeasured check; a check this catalogue has no words for (a
    newer scanner's) is named by its identifier rather than dropped."""
    key = f"rep.unmeasured.{item}"
    text = tr(key)
    return item if text == key else text


def _cleartext_grade(result: EndpointResult, policy: Policy) -> None:
    """F / insecure with a score of 0 for a service that carries mail in the clear (no
    STARTTLS, or one it refuses): there is no transport security to weigh, so it counts as
    0 in the fleet average instead of vanishing from it and flattering the mean."""
    result.grade = policy.grade_ladder[-1]
    result.verdict = Verdict.INSECURE
    result.score = ScoreBreakdown(base_score=0, final_score=0)


#: A temporary refusal in a server's reply, as the probes record it in ``error``.
_REFUSED_FOR_NOW = re.compile(r"(?<!\d)421(?!\d)")


def _mark_incomplete(result: EndpointResult, t: Optional[Translator]) -> None:
    """The effect of an incomplete scan (a probe that kept failing for a network reason).

    What was not measured cannot vouch for the service: the verdict is never better than
    ``unknown`` (a worse one measured stays), and a SCAN-INCOMPLETE finding says what is
    missing. The grade stays what the measured part earned -- it is a ceiling the missing
    part can only lower -- and the reports mark it as incomplete.
    """
    if not result.incomplete:
        return
    result.verdict = worse_verdict(result.verdict, Verdict.UNKNOWN)
    if not any(finding.id == "SCAN-INCOMPLETE" for finding in result.findings):
        tr = _translator(t)
        causes = result.unmeasured_causes
        # Every item with its cause, the network's too: one wording in every format (R12).
        labels = [f"{unmeasured_label(tr, item)} ({unmeasured_reason(tr, result, item)})"
                  for item in result.unmeasured]
        network = [unmeasured_label(tr, item) for item in result.unmeasured
                   if item not in causes]
        other = [label for item, label in zip(result.unmeasured, labels) if item in causes]
        missing = ", ".join(network) or tr("rep.unmeasured.unspecified")
        # The items are said in the reader's words, as the description is (R3-08); the ids
        # stay in the service's own ``unmeasured`` for the machine-readable formats.
        finding = make_finding(
            t, "SCAN-INCOMPLETE", Severity.HIGH, items=labels, missing=missing)
        if other and not network:
            # Nothing the network caused: neither its words nor its remedy (R7-03).
            finding.description = tr("fnd.SCAN-INCOMPLETE.description_not_network",
                                     missing=", ".join(other))
            finding.remediation = tr("fnd.SCAN-INCOMPLETE.remediation_not_network")
        elif other:
            finding.description += " " + tr("fnd.SCAN-INCOMPLETE.also_not_network",
                                            missing=", ".join(other))
        if result.error and _REFUSED_FOR_NOW.search(result.error):
            # A 421 ("service not available, closing channel", RFC 5321 4.2.3) to a client that
            # was talking to the server a moment before is a connection limiter, not an outage:
            # say so, and how to let the scan through, instead of a generic network failure.
            finding.description += " " + tr("fnd.SCAN-INCOMPLETE.rate_limited")
        result.findings.append(finding)


# --------------------------------------------------------------------------- #
# The ready-to-paste configuration block
# --------------------------------------------------------------------------- #

#: The server software a greeting names, when it does.
_FLAVOUR_RE = re.compile(r"(postfix|dovecot|exim)", re.IGNORECASE)

#: The software the block is written for when the greeting names none: the MTA for SMTP, the
#: mailbox server for IMAP/POP3/ManageSieve.
_DEFAULT_FLAVOUR = {"smtp": "Postfix", "imap": "Dovecot", "pop3": "Dovecot",
                    "managesieve": "Dovecot"}

#: The software the block can be written for; anything else is carried over by the operator.
_KNOWN_FLAVOURS = ("Postfix", "Dovecot")

#: Cipher-suite shape tag (:func:`tls.constants.cipher_suite_tags`) -> the OpenSSL
#: cipher-string keyword that excludes that whole family. Only these keywords are ever
#: emitted -- never a suite name the tool would have to guess the OpenSSL spelling of.
_EXCLUSION_KEYWORDS: Tuple[Tuple[str, str], ...] = (
    ("anon", "aNULL"), ("null", "eNULL"), ("export", "EXPORT"), ("rc4", "RC4"),
    ("3des", "3DES"), ("des", "DES"), ("md5", "MD5"),
)

#: The protocol versions the block retires, and the ones that must remain for it to be safe.
_WEAK_PROTOCOL_IDS = ("ssl2", "ssl3", "tls1_0", "tls1_1")
_MODERN_PROTOCOL_IDS = frozenset({"tls1_2", "tls1_3"})

#: Findings no directive closes: they are fixed by renewing or reissuing the certificate.
_CERTIFICATE_FINDINGS = frozenset({
    "certificate-weak", "certificate-insecure", "CERT-UNREADABLE", "CERT-REVOKED",
    "CERT-REVOCATION-UNKNOWN", "CERT-BAD-SIGNATURE", "CERT-EXPIRING-SOON",
    "CERT-OTHER-EXPIRING-SOON",
    "CERT-WEAK-INTERMEDIATE",
    "CERT-INTERMEDIATE-NO-KEYCERTSIGN", "CERT-PATH-LENGTH-EXCEEDED", "OCSP-MUST-STAPLE-VIOLATED",
    "CAA-FORBIDS-ISSUANCE", "CAA-FORBIDS-WILDCARD",
})

#: Vulnerabilities only an upgrade of the server software closes.
_UPGRADE_ONLY = frozenset({"HEARTBLEED", "CCS-INJECTION", "STARTTLS-INJECTION"})

#: The submission port, where mail is handed in with credentials (RFC 6409).
_SUBMISSION_PORT = 587

#: Per software: the directive (or directives) for each thing the block can change.
_DIRECTIVES: Dict[str, Dict[str, List[Tuple[str, str]]]] = {
    "Postfix": {
        "starttls": [("smtpd_tls_security_level", "may")],
        "protocols": [
            ("smtpd_tls_protocols", "!SSLv2,!SSLv3,!TLSv1,!TLSv1.1"),
            ("smtpd_tls_mandatory_protocols", "!SSLv2,!SSLv3,!TLSv1,!TLSv1.1"),
        ],
        "ciphers": [("smtpd_tls_ciphers", "high"), ("smtpd_tls_mandatory_ciphers", "high")],
        "preference": [("tls_preempt_cipherlist", "yes")],
        "auth": [("smtpd_tls_auth_only", "yes")],
        "dh": [
            ("smtpd_tls_eecdh_grade", "auto"),
            ("smtpd_tls_dh1024_param_file", "/etc/postfix/dh2048.pem"),
        ],
        "compression": [("tls_ssl_options", "NO_COMPRESSION")],
    },
    "Dovecot": {
        "starttls": [("ssl", "required")],
        "protocols": [("ssl_min_protocol", "TLSv1.2")],
        "ciphers": [],
        "preference": [("ssl_prefer_server_ciphers", "yes")],
        "auth": [("disable_plaintext_auth", "yes")],
        "dh": [("ssl_dh", "</etc/dovecot/dh.pem")],
        "compression": [("ssl_options", "no_compression")],
    },
}

#: Dovecot 2.4 renamed or dropped these settings, and an unknown setting is a FATAL
#: configuration error in either version (doveconf refuses to start). Each entry is the 2.4
#: spelling of the same change (``None``: 2.4 has no such setting -- TLS compression is off in
#: every OpenSSL 2.4 builds against). The rest of the Dovecot table reads the same in both.
_DOVECOT_24: Dict[str, Optional[List[Tuple[str, str]]]] = {
    "preference": [("ssl_server_prefer_ciphers", "server")],
    "auth": [("auth_allow_cleartext", "no")],
    "dh": [("ssl_server_dh_file", "/etc/dovecot/dh.pem")],
    "compression": None,
}


def dovecot_version(result: EndpointResult) -> Optional[str]:
    """``"2.4"`` when the service shows it is Dovecot 2.4, else ``None`` (unknown).

    Dovecot's greeting carries no version. IMAP4rev2 (RFC 9051) is the one thing 2.4 says
    that 2.3 never does, so an IMAP service advertising it is 2.4; nothing on the wire marks a
    2.3, so the absence proves nothing.
    """
    return "2.4" if "IMAP4REV2" in result.capabilities else None


def config_flavour(result: EndpointResult) -> Tuple[str, Optional[str]]:
    """The software the configuration block is written for, and what the greeting named.

    Returns ``(flavour, detected)``: ``flavour`` is always one of the software the block can
    be written for (Postfix or Dovecot -- the one named in the greeting, else the usual one
    for the service); ``detected`` is the name the greeting carried, or ``None``.
    """
    match = _FLAVOUR_RE.search(result.banner)
    detected = match.group(1).capitalize() if match else None
    if detected in _KNOWN_FLAVOURS:
        return detected, detected
    return _DEFAULT_FLAVOUR.get(result.protocol, "Postfix"), detected


def _exclusion_keywords(
    result: EndpointResult, policy: Policy,
) -> Tuple[List[str], List[str], List[str]]:
    """The cipher-string keywords that exclude the weak/insecure suites offered.

    Returns ``(keywords, covered, uncovered)``: the keywords to emit, the bad suites those
    keywords retire, and the bad suites no keyword covers (they are named in the comment,
    never guessed into a directive).
    """
    bad: List[str] = [
        suite.name for suite in result.cipher_suites
        if policy.classify_cipher(suite.name).category in (Category.WEAK, Category.INSECURE)
    ]
    tags_of = {name: set(cipher_suite_tags(name)) for name in bad}
    keywords = [keyword for tag, keyword in _EXCLUSION_KEYWORDS
                if any(tag in tags for tags in tags_of.values())]
    mapped_tags = {tag for tag, _keyword in _EXCLUSION_KEYWORDS}
    covered = [name for name in bad if tags_of[name] & mapped_tags]
    uncovered = [name for name in bad if not tags_of[name] & mapped_tags]
    return keywords, covered, uncovered


def _class_closes(result: EndpointResult, key: str, retired: Set[str]) -> Tuple[str, ...]:
    """The ``<class>-weak`` / ``<class>-insecure`` findings a change closes -- and nothing
    unless the change retires EVERY entry of that class the policy called weak or insecure.

    A directive that drops SSL 3.0 and TLS 1.0 does not close "weak protocols" when the
    policy in force also calls TLS 1.2 weak, and a cipher exclusion does not close "insecure
    cipher suites" while a suite no keyword covers stays on offer. Claiming it would make the
    remediation plan count a finding that survives the change, so the honest answer is
    silence: the comment above the line still names exactly what it removes.
    """
    closed: List[str] = []
    for category in (Category.WEAK, Category.INSECURE):
        # Each category on its own: excluding every insecure suite closes "insecure cipher
        # suites" even while a weak CBC-SHA one stays (and is still reported as weak).
        named = {entry.name for cls in result.classes if cls.key == key
                 for entry in cls.algorithms if entry.category is category}
        if named and named <= retired:
            closed.append(f"{key}-{category.value}")
    # A vulnerability found on the offer (RC4, anonymous suites, Sweet32...) is closed with
    # it when every suite or version it was found on is retired.
    closed.extend(match.id for match in result.vulnerabilities
                  if match.evidence and not match.version_based
                  and match.counts_against_the_server and set(match.evidence) <= retired)
    # In the order found (the classes first, then the vulnerabilities as the engine lists
    # them), never sorted by identifier: what a change closes cannot depend on a name.
    return tuple(dict.fromkeys(closed))


def _cipher_directives(flavour: str, keywords: List[str]) -> List[Tuple[str, str]]:
    if flavour == "Postfix":
        return _DIRECTIVES[flavour]["ciphers"] + [
            ("smtpd_tls_exclude_ciphers", ", ".join(keywords))]
    return [("ssl_cipher_list", "HIGH:" + ":".join(f"!{keyword}" for keyword in keywords))]


def build_recommendations(
    result: EndpointResult, policy: Policy, t: Optional[Translator] = None,
) -> List[Recommendation]:
    """The configuration block that closes the findings configuration can close.

    Only directives for problems PRESENT on this service are emitted, each under a comment
    that says what it changes and what it removes; a problem configuration cannot fix (a
    certificate to renew, software to upgrade) becomes a comment-only line so the block
    never over-promises. Empty when the service has nothing to change.

    Every block also records WHAT it closes (:attr:`~..models.Recommendation.closes`), on its
    first line: the fleet remediation plan ranks a change by the findings it retires, and only
    the builder knows which problem a line was emitted for.
    """
    tr = t if t is not None else Translator(DEFAULT_LANGUAGE, MESSAGES)
    flavour, detected = config_flavour(result)
    table = _DIRECTIVES[flavour]
    finding_ids = {finding.id for finding in result.findings}
    recs: List[Recommendation] = []
    # Only a greeting that names Dovecot makes IMAP4rev2 evidence of Dovecot 2.4: another
    # IMAP server (Stalwart...) speaks it too, and gets the block for Dovecot's defaults.
    dovecot = dovecot_version(result) if detected == "Dovecot" else None

    def emit(lines: List[Tuple[str, str]], comment: str, closes: Sequence[str] = (),
             change: str = "") -> None:
        # Postfix's main.cf and Dovecot's config both read ``name = value``. The comment and
        # what the block closes go on its first line; the rest continue the same block.
        if flavour == "Dovecot" and change in _DOVECOT_24:
            renamed = _DOVECOT_24[change]
            if dovecot == "2.4":
                if renamed is None:
                    recs.append(Recommendation("", "", comment + " " + tr(
                        f"rep.rec.dovecot24_no_{change}"), closes=tuple(closes)))
                    return
                lines = renamed
            else:
                # Unknown version: a line in the wrong version's spelling stops Dovecot from
                # starting, so neither is offered as a line to paste -- both are named.
                spell = "; ".join(f"{name} = {value}" for name, value in lines)
                new = "; ".join(f"{name} = {value}" for name, value in renamed or ()) or (
                    tr(f"rep.rec.dovecot24_no_{change}"))
                recs.append(Recommendation("", "", comment + " " + tr(
                    "rep.rec.dovecot_versions", v23=spell, v24=new), closes=tuple(closes)))
                return
        for index, (directive, value) in enumerate(lines):
            recs.append(Recommendation(
                directive, value, comment if index == 0 else "", separator=" = ",
                closes=tuple(closes) if index == 0 else (),
            ))

    if "STARTTLS-BROKEN" in finding_ids:
        # STARTTLS is already offered: the level is not what is wrong, the certificate or key
        # is. No line to paste, so the plan never counts one as the fix (C-07).
        recs.append(Recommendation("", "", tr("rep.rec.starttls_broken"),
                                   closes=("STARTTLS-BROKEN",)))
    elif "NO-STARTTLS" in finding_ids:
        directive, value = table["starttls"][0]
        comment = tr("rep.rec.security_level", host=result.host)
        if flavour == "Postfix" and result.port == _SUBMISSION_PORT:
            # Requiring TLS is a per-service override in master.cf: in main.cf the same key
            # would also bind the port-25 relay, which MUST NOT require STARTTLS (RFC 3207 4).
            recs.append(Recommendation(
                "-o smtpd_tls_security_level", "encrypt",
                comment + " " + tr("rep.rec.security_level_encrypt"), separator="=",
                closes=("NO-STARTTLS",)))
        else:
            emit([(directive, value)], comment, ("NO-STARTTLS",))

    supported = {support.id: support.name for support in result.protocols if support.supported}
    weak_versions = [supported[pid] for pid in _WEAK_PROTOCOL_IDS if pid in supported]
    if weak_versions:
        modern = bool(_MODERN_PROTOCOL_IDS & set(supported))
        comment = tr("rep.rec.safe_now") if modern else tr("rep.rec.none_offered")
        comment += " " + tr("rep.rec.removes", names=", ".join(weak_versions))
        emit(table["protocols"], tr("rep.rec.protocols") + " " + comment,
             _class_closes(result, "protocol", set(weak_versions)))

    keywords, covered, uncovered = _exclusion_keywords(result, policy)
    if covered or uncovered:
        remaining = len(result.cipher_suites) - len(covered) - len(uncovered)
        comment = tr("rep.rec.safe_now") if remaining else tr("rep.rec.none_offered")
        if covered:
            comment += " " + tr("rep.rec.removes", names=", ".join(covered))
        if uncovered:
            comment += " " + tr("rep.rec.ciphers_unmapped", names=", ".join(uncovered))
        cipher_closes = _class_closes(result, "cipher", set(covered))
        if keywords:
            emit(_cipher_directives(flavour, keywords), tr("rep.rec.ciphers") + " " + comment,
                 cipher_closes)
        else:
            recs.append(Recommendation("", "", comment, closes=cipher_closes))

    features = result.features
    if features is not None and features.enforces_cipher_preference is False:
        emit(table["preference"], tr("rep.rec.cipher_preference"), ("TLS-NO-CIPHER-PREFERENCE",),
             "preference")
    if "SMTP-AUTH-CLEARTEXT" in finding_ids:
        emit(table["auth"], tr("rep.rec.auth_only"), ("SMTP-AUTH-CLEARTEXT",), "auth")
    cleartext = {"IMAP-CLEARTEXT-LOGIN", "POP3-CLEARTEXT-LOGIN", "MANAGESIEVE-CLEARTEXT-AUTH"}
    if finding_ids & cleartext:
        emit(table["auth"], tr("rep.rec.plaintext_auth"), tuple(sorted(cleartext)), "auth")
    vulnerability_ids = {match.id for match in result.vulnerabilities}
    if "WEAK-DH" in finding_ids or "LOGJAM" in vulnerability_ids:
        path = table["dh"][-1][1].lstrip("<")
        emit(table["dh"], tr("rep.rec.dh_params", path=path), ("LOGJAM", "WEAK-DH"), "dh")
    if "TLS-COMPRESSION" in finding_ids:
        emit(table["compression"], tr("rep.rec.compression"), ("TLS-COMPRESSION",),
             "compression")
    if "WEAK-SASL-MECHANISM" in finding_ids:
        weak = sorted(offered_sasl(result) & _WEAK_SASL_MECHANISMS)
        recs.append(Recommendation("", "", tr("rep.rec.sasl", names=", ".join(weak)),
                                   closes=("WEAK-SASL-MECHANISM",)))
    if "signature-sha1-on-request" in finding_ids:
        recs.append(Recommendation("", "", tr("rep.rec.sha1_sigalgs"),
                                   closes=("signature-sha1-on-request",)))
    if "CERT-INCOMPLETE-CHAIN" in finding_ids:
        recs.append(Recommendation("", "", tr("rep.rec.full_chain"),
                                   closes=("CERT-INCOMPLETE-CHAIN",)))
    upgrade_only = sorted(vulnerability_ids & _UPGRADE_ONLY)
    if upgrade_only:
        recs.append(Recommendation(
            "", "", tr("rep.rec.not_every_finding", names=", ".join(upgrade_only)),
            closes=tuple(upgrade_only)))
    certificate_findings = sorted(finding_ids & _CERTIFICATE_FINDINGS)
    if certificate_findings:
        recs.append(Recommendation(
            "", "", tr("rep.rec.not_config", names=", ".join(certificate_findings)),
            closes=tuple(certificate_findings)))

    if not recs:
        return []
    if flavour == "Dovecot" and dovecot is None and any(
            not entry.directive and "2.4" in entry.comment for entry in recs):
        recs.insert(0, Recommendation("", "", tr("rep.rec.dovecot_version_unknown")))
    if detected is None:
        recs.insert(0, Recommendation("", "", tr("rep.rec.flavour_unknown", software=flavour)))
    elif detected != flavour:
        recs.insert(0, Recommendation(
            "", "", tr("rep.rec.flavour_other", detected=detected, software=flavour)))
    return recs

