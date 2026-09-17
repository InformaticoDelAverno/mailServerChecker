"""Turning what a mail service offers into a grade, a verdict and findings.

The policy (``data/algorithms.json``) classifies every protocol version, cipher
suite, key-exchange group and signature; this weighs those classifications into a
score and an A+..F grade, applies the grade caps a serious weakness earns, derives
a verdict from the worst thing on offer, and lists the weaknesses as findings. A
service that carries mail in the clear -- no STARTTLS -- is graded F / insecure
before any of that, because there is no transport security to weigh.
"""

from __future__ import annotations

import time
from typing import Dict, List, Optional, Tuple

from . import vulnerabilities
from .models import (
    AlgorithmAssessment,
    CaaInfo,
    CaaRecord,
    Category,
    CertificateChain,
    ClassAssessment,
    DaneInfo,
    EndpointResult,
    Finding,
    ScoreBreakdown,
    Severity,
    TlsCompressionStatus,
    TlsFeatures,
    TrustStatus,
    Verdict,
    class_label,
)
from .policy import Classification, Policy, worst_category
from .strength import compute_security_strength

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
        score=policy.category_score(classification.category),
    )


def _class(key: str, algorithms: List[AlgorithmAssessment], policy: Policy) -> ClassAssessment:
    worst = worst_category([entry.category for entry in algorithms])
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


def _certificate_class(result: EndpointResult, policy: Policy) -> ClassAssessment:
    chain = result.certificate
    if chain is None or chain.leaf is None:
        return ClassAssessment(key="certificate", label=class_label("certificate"))
    leaf = chain.leaf
    problems: List[Tuple[Category, str]] = []
    if leaf.key_type == "RSA" and (leaf.key_bits or 0) < 2048:
        problems.append((Category.WEAK, "RSA key below 2048 bits"))
    algorithm = leaf.signature_algorithm.lower()
    if "sha1" in algorithm or "md5" in algorithm:
        problems.append((Category.WEAK, "weak signature algorithm (SHA-1/MD5)"))
    if leaf.extended_key_usages and "serverAuth" not in leaf.extended_key_usages:
        problems.append((Category.WEAK, "no serverAuth extended key usage"))
    if leaf.roca_vulnerable:
        problems.append((Category.INSECURE, "RSA key vulnerable to ROCA (CVE-2017-15361)"))
    if leaf.is_ca:
        problems.append((Category.WEAK, "leaf certificate is marked as a CA"))
    if _revoked(chain):
        problems.append((Category.INSECURE, "revoked"))
    if chain.hostname_matches is False:
        problems.append((Category.WEAK, "hostname mismatch"))
    if leaf.is_self_signed:
        problems.append((Category.WEAK, "self-signed"))
    if chain.trust is TrustStatus.UNTRUSTED:
        problems.append((Category.WEAK, "chain does not reach a trusted root"))
    now = time.time()
    if leaf.is_expired(now) or leaf.is_not_yet_valid(now) or chain.trust in (
        TrustStatus.EXPIRED, TrustStatus.NOT_YET_VALID
    ):
        problems.append((Category.INSECURE, "expired or not yet valid"))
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


def _classify(result: EndpointResult, policy: Policy) -> List[ClassAssessment]:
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
        _algorithm(group.name, policy.classify_group(group.name), policy)
        for group in result.groups
    ]
    signatures = [
        _algorithm(scheme, policy.classify_signature(scheme), policy)
        for scheme in result.signature_algorithms
    ]
    return [
        _class("protocol", protocols, policy),
        _class("cipher", ciphers, policy),
        _class("group", groups, policy),
        _class("signature", signatures, policy),
        _certificate_class(result, policy),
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
    if leaf is not None and result.certificate is not None:
        invalid = (
            result.certificate.hostname_matches is False
            or leaf.is_expired(time.time())
            or _revoked(result.certificate)
            or result.certificate.trust in (
                TrustStatus.UNTRUSTED, TrustStatus.EXPIRED, TrustStatus.NOT_YET_VALID
            )
        )
        checks.append(("certificate_invalid", invalid))
        checks.append(("self_signed", leaf.is_self_signed))
    return [name for name, condition in checks if condition and name in available]


def _verdict(classes: List[ClassAssessment]) -> Verdict:
    worst = worst_category(
        [cls.worst_category for cls in classes if cls.worst_category is not None]
    )
    if worst is None:
        return Verdict.UNKNOWN
    return _VERDICT_FOR_CATEGORY[worst]


def _findings(classes: List[ClassAssessment]) -> List[Finding]:
    findings: List[Finding] = []
    for cls in classes:
        for bad in (Category.INSECURE, Category.WEAK):
            names = [entry.name for entry in cls.algorithms if entry.category is bad]
            if names:
                severity = Severity.HIGH if bad is Category.INSECURE else Severity.MEDIUM
                findings.append(
                    Finding(
                        id=f"{cls.key}-{bad.value}",
                        severity=severity,
                        title=f"{cls.label}: {bad.value}",
                        description=f"{cls.label} classified {bad.value}: {', '.join(names)}.",
                        items=names,
                    )
                )
    return findings


def _caa_forbids(records: List[CaaRecord], tag: str) -> bool:
    """Whether a CAA property forbids issuance outright: at least one record of ``tag`` and
    every one names an empty issuer. An empty ``issue``/``issuewild`` value authorises no CA
    at all (RFC 8659 4.2), so a certificate that exists anyway was issued against the policy.
    The issuer domain is the text before any ``;`` parameters."""
    relevant = [record for record in records if record.tag.lower() == tag]
    return bool(relevant) and all(not record.value.split(";", 1)[0].strip() for record in relevant)


def _caa_findings(caa: Optional[CaaInfo], chain: Optional[CertificateChain]) -> List[Finding]:
    """Findings from the mail host's CAA policy, cross-referenced with the served certificate.

    A policy that is not DNSSEC-authentic is spoofable and only worth a note. An authentic
    policy that forbids issuing the very certificate being served is an unambiguous anomaly --
    mis-issuance, or a policy tightened after the certificate was issued -- and needs no
    CA-identity table (see :func:`_caa_forbids`), so it is reported without the false
    positives that matching an issuer against a CAA identifier would incur.
    """
    if caa is None or not caa.records:
        return []
    if caa.dnssec_validated is False:
        return [Finding("CAA-NOT-DNSSEC", Severity.LOW, "CAA policy is not DNSSEC-signed",
            "The host publishes a CAA policy but it is not authenticated by DNSSEC, so it can "
            "be stripped or forged toward a CA at issuance time and offers no real restriction.",
            remediation="Sign the zone with DNSSEC so the CAA policy cannot be spoofed.")]
    leaf = chain.certificates[0] if chain and chain.certificates else None
    if caa.dnssec_validated is not True or leaf is None:
        return []
    if any(name.startswith("*.") for name in leaf.sans):
        has_issuewild = any(record.tag.lower() == "issuewild" for record in caa.records)
        # Wildcards are governed by issuewild when present, otherwise by issue (RFC 8659 4.3).
        forbidden = _caa_forbids(caa.records, "issuewild") or (
            not has_issuewild and _caa_forbids(caa.records, "issue"))
        if forbidden:
            return [Finding("CAA-FORBIDS-WILDCARD", Severity.HIGH,
                "Served wildcard certificate violates the CAA policy",
                "The DNSSEC-authentic CAA policy authorises no CA to issue a wildcard "
                "certificate for this host, yet a wildcard certificate is served: possible "
                "mis-issuance, or a policy tightened after the certificate was issued.",
                remediation="Reconcile the CAA record with the certificate: authorise the "
                "issuing CA, or replace the certificate with one from an authorised CA.")]
    elif _caa_forbids(caa.records, "issue"):
        return [Finding("CAA-FORBIDS-ISSUANCE", Severity.HIGH,
            "Served certificate violates the CAA policy",
            "The DNSSEC-authentic CAA policy authorises no CA to issue a certificate for this "
            "host, yet a certificate is served: possible mis-issuance, or a policy tightened "
            "after the certificate was issued.",
            remediation="Reconcile the CAA record with the certificate: authorise the issuing "
            "CA, or replace the certificate with one from an authorised CA.")]
    return []


def _stapling_findings(result: EndpointResult) -> List[Finding]:
    """Findings about the service's OCSP stapling: a stapled response that does not validate,
    or a must-staple certificate the server serves without actually stapling one."""
    findings: List[Finding] = []
    chain = result.certificate
    leaf = chain.leaf if chain is not None else None
    stapled = result.features.ocsp_stapling if result.features is not None else None
    if chain is not None and chain.stapled_ocsp == "invalid":
        findings.append(Finding("OCSP-STAPLE-INVALID", Severity.MEDIUM,
            "Stapled OCSP response is not valid",
            "The server staples an OCSP response, but it is not authentic or is stale, so a "
            "client cannot rely on it to confirm the certificate has not been revoked."))
    if leaf is not None and leaf.ocsp_must_staple and stapled is False:
        findings.append(Finding("OCSP-MUST-STAPLE-VIOLATED", Severity.HIGH,
            "Must-staple certificate served without a stapled OCSP response",
            "The certificate carries the OCSP must-staple extension, which requires the server "
            "to staple a current OCSP response, yet none was stapled: conformant clients reject "
            "the connection.",
            remediation="Enable OCSP stapling on the service, or reissue the certificate without "
            "the must-staple extension."))
    return findings


def _feature_findings(features: Optional[TlsFeatures]) -> List[Finding]:
    """Findings from the handshake-level features: missing hardening, or TLS compression.

    Each fires only on a definite ``False``/``ENABLED`` -- never on ``None`` (not measured)
    -- so "we did not establish it" is never reported as "the server lacks it".
    """
    if features is None:
        return []
    findings: List[Finding] = []
    if features.secure_renegotiation is False:
        findings.append(Finding("TLS-INSECURE-RENEGOTIATION", Severity.MEDIUM,
            "No secure renegotiation (RFC 5746)",
            "The TLS 1.2 service does not support secure renegotiation, so if it renegotiates "
            "at all it is open to the CVE-2009-3555 plaintext-injection attack.",
            remediation="Enable RFC 5746 renegotiation_info, or disable renegotiation."))
    if features.extended_master_secret is False:
        findings.append(Finding("TLS-NO-EXTENDED-MASTER-SECRET", Severity.LOW,
            "No extended master secret (RFC 7627)",
            "The TLS 1.2 service does not support the extended master secret, leaving it open "
            "to the Triple Handshake attack.",
            remediation="Enable the extended_master_secret extension."))
    if features.encrypt_then_mac is False:
        findings.append(Finding("TLS-NO-ENCRYPT-THEN-MAC", Severity.LOW,
            "CBC suites without Encrypt-then-MAC (RFC 7366)",
            "The negotiated CBC cipher suite uses MAC-then-encrypt, the construction the "
            "Lucky13 and other padding-oracle attacks target.",
            remediation="Prefer AEAD suites, or enable Encrypt-then-MAC for CBC."))
    if features.fallback_scsv is False:
        findings.append(Finding("TLS-NO-FALLBACK-SCSV", Severity.LOW,
            "No TLS_FALLBACK_SCSV downgrade protection (RFC 7507)",
            "The service does not reject a signalled downgrade, so an attacker can force it to "
            "an older protocol both sides would otherwise avoid.",
            remediation="Honour TLS_FALLBACK_SCSV."))
    if features.downgrade_sentinel is False:
        findings.append(Finding("TLS-NO-DOWNGRADE-SENTINEL", Severity.LOW,
            "No TLS 1.3 downgrade sentinel (RFC 8446)",
            "The 1.3-capable service does not set the downgrade sentinel when it negotiates "
            "TLS 1.2, so a downgrade to 1.2 is invisible to a 1.3 client.",
            remediation="Update the TLS stack to one that sets the RFC 8446 downgrade sentinel."))
    if features.enforces_cipher_preference is False:
        findings.append(Finding("TLS-NO-CIPHER-PREFERENCE", Severity.LOW,
            "Server does not impose its cipher order",
            "The TLS 1.2 service takes the client's cipher order, so a steered client can pull "
            "the connection to the weakest suite both sides share.",
            remediation="Configure the server to enforce its own cipher preference."))
    if features.grease_tolerant is False:
        findings.append(Finding("TLS-GREASE-INTOLERANT", Severity.LOW,
            "Server is not GREASE-tolerant (RFC 8701)",
            "The service rejects a handshake carrying GREASE values it should ignore, a sign "
            "of a brittle stack that may break as TLS evolves.",
            remediation="Update the TLS stack to one that ignores unknown (GREASE) values."))
    if features.compression is TlsCompressionStatus.ENABLED:
        findings.append(Finding("TLS-COMPRESSION", Severity.HIGH,
            "TLS compression is enabled (CRIME)",
            "The service agrees to TLS-level compression, the channel the CRIME attack uses to "
            "recover secrets such as authentication tokens.",
            remediation="Disable TLS compression."))
    if features.early_data:
        findings.append(Finding("TLS-0RTT-ENABLED", Severity.LOW,
            "TLS 1.3 0-RTT early data is enabled",
            "The service offers TLS 1.3 0-RTT early data, which an on-path attacker can capture "
            "and replay, duplicating a non-idempotent request (RFC 8446 8, 2.3).",
            remediation="Disable 0-RTT unless every early-data request is idempotent."))
    return findings


def _cleartext_auth_findings(result: EndpointResult) -> List[Finding]:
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
    if result.protocol == "smtp" and "AUTH" in capabilities:
        return [Finding("SMTP-AUTH-CLEARTEXT", Severity.MEDIUM,
            "SMTP AUTH offered before STARTTLS",
            "The service advertises SMTP AUTH in its cleartext EHLO, before STARTTLS, so a "
            "client can send credentials over an unencrypted connection (RFC 3207, RFC 8314).",
            remediation="Advertise AUTH only after STARTTLS has been negotiated.")]
    if result.protocol == "imap" and "LOGINDISABLED" not in capabilities:
        return [Finding("IMAP-CLEARTEXT-LOGIN", Severity.MEDIUM,
            "IMAP LOGIN allowed before STARTTLS",
            "The service does not advertise LOGINDISABLED, so it accepts a plaintext LOGIN "
            "before STARTTLS and a client can send credentials in the clear (RFC 2595).",
            remediation="Advertise LOGINDISABLED until STARTTLS has been negotiated.")]
    if result.protocol == "pop3" and ("USER" in capabilities or "SASL" in capabilities):
        return [Finding("POP3-CLEARTEXT-LOGIN", Severity.MEDIUM,
            "POP3 authentication offered before STLS",
            "The service offers USER/SASL authentication before STLS, so a client can send "
            "credentials over an unencrypted connection (RFC 2595).",
            remediation="Require STLS before offering USER or SASL authentication.")]
    return []


#: The RFC 7672 3.1.3 "SHOULD NOT" certificate usages for SMTP DANE: PKIX-TA(0), PKIX-EE(1).
_DANE_PKIX_USAGES = frozenset({0, 1})


def _dane_findings(dane: Optional[DaneInfo], port: int) -> List[Finding]:
    """Findings from the DANE/TLSA result on a mail exchanger: a pin that the served
    certificate violates, one that is not DNSSEC-authenticated (so it cannot be trusted),
    or -- on the SMTP port -- a PKIX certificate usage RFC 7672 tells senders not to use."""
    if dane is None or not dane.records:
        return []
    findings: List[Finding] = []
    if dane.matches is False:
        findings.append(Finding("DANE-MISMATCH", Severity.HIGH,
            "Certificate does not match the DANE TLSA record",
            "The host publishes a TLSA record, but the certificate the server presents does not "
            "satisfy it, so a sender that enforces DANE refuses to deliver -- a misconfiguration, "
            "or a certificate substituted on the path.",
            remediation="Reconcile the TLSA record with the served certificate."))
    if dane.dnssec_validated is False:
        findings.append(Finding("DANE-NOT-DNSSEC", Severity.MEDIUM,
            "DANE TLSA record is not DNSSEC-signed",
            "The TLSA record is not authenticated by DNSSEC, so it can be forged or stripped and "
            "the pin cannot be trusted -- DANE gives no protection.",
            remediation="Sign the zone with DNSSEC."))
    if port == 25 and any(record.usage in _DANE_PKIX_USAGES for record in dane.records):
        findings.append(Finding("DANE-TLSA-PKIX-USAGE", Severity.LOW,
            "TLSA record uses a PKIX certificate usage not recommended for SMTP",
            "A TLSA record on this exchanger uses certificate usage PKIX-TA(0) or PKIX-EE(1); "
            "RFC 7672 3.1.3 says SMTP DANE SHOULD NOT use them, because a sending MTA "
            "authenticates opportunistically and has no reliable WebPKI trust path to an MX "
            "hostname, so the PKIX constraint adds no assurance and can make delivery fail.",
            remediation="Publish the TLSA record with usage DANE-EE(3) or DANE-TA(2)."))
    if any(record.matching == 0 for record in dane.records):
        findings.append(Finding("DANE-TLSA-FULL-MATCH", Severity.INFO,
            "TLSA record stores the full certificate instead of a digest",
            "A TLSA record uses matching type Full(0), embedding the whole certificate or key "
            "rather than a SHA-256 digest; RFC 7671 3.1.2 recommends against it -- it bloats the "
            "DNS response with no security benefit, and the record must be reissued whenever the "
            "certificate is renewed.",
            remediation="Publish the TLSA record with matching type SHA-256(1)."))
    return findings


_EXPIRY_WARNING_DAYS = 21


def _certificate_findings(chain: Optional[CertificateChain]) -> List[Finding]:
    """Findings about the served certificate that do not change the grade: a chain the tool had
    to complete via AIA (so it was served incomplete), or a still-valid certificate expiring
    soon (the operational heads-up before the already-expired grade cap kicks in)."""
    if chain is None:
        return []
    findings: List[Finding] = []
    if chain.aia_completed:
        findings.append(Finding("CERT-INCOMPLETE-CHAIN", Severity.LOW,
            "Server sent an incomplete certificate chain",
            "The server did not send its intermediate certificate(s); the chain was completed by "
            "fetching them via the AIA extension. Clients that do not fetch AIA will fail to "
            "validate the certificate.",
            remediation="Configure the server to send the full chain (leaf and intermediates)."))
    leaf = chain.leaf
    if leaf is not None:
        days = leaf.days_until_expiry(time.time())
        if days is not None and 0 <= days < _EXPIRY_WARNING_DAYS:
            findings.append(Finding("CERT-EXPIRING-SOON", Severity.LOW,
                f"Certificate expires in {days} day(s)",
                f"The served certificate expires in {days} day(s). When it lapses, the service "
                "fails closed for any sender that requires valid TLS (DANE or MTA-STS enforce).",
                remediation="Renew the certificate before it expires."))
    for offset, cert in enumerate(chain.certificates[1:], start=1):
        # a chain is only as strong as its weakest link; the leaf is graded above, and a root's
        # own key/signature is a trust-anchor matter, so this checks the intermediates.
        if cert.is_self_signed:
            continue
        weak = []
        if cert.key_type == "RSA" and (cert.key_bits or 0) < 2048:
            weak.append(f"RSA {cert.key_bits or 0}-bit key")
        if any(hash_name in cert.signature_algorithm.lower() for hash_name in ("sha1", "md5")):
            weak.append("SHA-1/MD5 signature")
        if weak:
            findings.append(Finding("CERT-WEAK-INTERMEDIATE", Severity.MEDIUM,
                "Weak intermediate certificate in the chain",
                f"An intermediate certificate ({cert.subject or 'unnamed'}) is weak: "
                f"{', '.join(weak)}. A chain is only as strong as its weakest link, so this "
                "undermines the leaf however strong the leaf itself is.",
                remediation="Obtain a certificate whose issuing chain uses 2048-bit-or-stronger "
                "RSA (or EC) keys and SHA-256-or-stronger signatures."))
        if cert.key_cert_sign is False:
            # KeyUsage is present and explicitly withholds keyCertSign, yet this CA signed the
            # certificate below it (RFC 5280 4.2.1.3): a strict validator rejects the path.
            findings.append(Finding("CERT-INTERMEDIATE-NO-KEYCERTSIGN", Severity.MEDIUM,
                "Intermediate certificate not allowed to sign certificates",
                f"The intermediate certificate ({cert.subject or 'unnamed'}) has a KeyUsage "
                "extension that does not assert keyCertSign, yet it issued the certificate below "
                "it; RFC 5280 4.2.1.3 requires keyCertSign for a certificate-signing CA, so a "
                "strict validator rejects the chain.",
                remediation="Serve the correct issuing chain, or reissue the intermediate with "
                "keyCertSign in its KeyUsage."))
        following = sum(
            1 for below in chain.certificates[1:offset]
            if below.subject != below.issuer  # non-self-issued intermediates (RFC 5280 4.2.1.9)
        )
        if cert.path_length is not None and following > cert.path_length:
            findings.append(Finding("CERT-PATH-LENGTH-EXCEEDED", Severity.MEDIUM,
                "Certificate chain violates a pathLenConstraint",
                f"The intermediate certificate ({cert.subject or 'unnamed'}) sets "
                f"pathLenConstraint={cert.path_length}, but {following} intermediate "
                "certificate(s) follow it toward the leaf (RFC 5280 4.2.1.9), so a strict "
                "validator rejects the chain.",
                remediation="Fix the chain so no CA is followed by more intermediates than its "
                "pathLenConstraint allows."))
    return findings


#: SASL mechanisms RFC 8314 deprecates: MD5-based, and they need reversibly-stored credentials.
_WEAK_SASL_MECHANISMS = frozenset({"CRAM-MD5", "DIGEST-MD5"})



def _weak_sasl_findings(result: EndpointResult) -> List[Finding]:
    """A finding when the service advertises a deprecated SASL mechanism (RFC 8314)."""
    weak = sorted(set(result.auth_mechanisms) & _WEAK_SASL_MECHANISMS)
    if not weak:
        return []
    return [Finding(
        "WEAK-SASL-MECHANISM", Severity.LOW, "Deprecated SASL mechanism advertised",
        f"The service advertises the deprecated SASL mechanism(s) {', '.join(weak)}; they are "
        "MD5-based and require the server to store credentials in a recoverable form, so a "
        "breach of the mailstore exposes them (RFC 8314 recommends PLAIN over TLS instead).",
        remediation="Offer SCRAM-SHA-256 (or PLAIN over TLS) and stop offering "
        "CRAM-MD5/DIGEST-MD5.")]


def _sslv2_findings(result: EndpointResult) -> List[Finding]:
    """An SSL 2.0 server offering export ciphers makes DROWN practical, not just possible."""
    if not result.sslv2_export_ciphers:
        return []
    return [Finding("SSLV2-EXPORT-CIPHERS", Severity.HIGH, "SSL 2.0 offers export ciphers",
        "The SSL 2.0 handshake offers 40-bit export ciphers, which makes the DROWN attack "
        "(CVE-2016-0800) practical rather than merely possible.",
        remediation="Disable SSL 2.0 entirely.")]


def assess(result: EndpointResult, policy: Policy) -> None:
    """Fill ``result`` with its grade, verdict, strength and findings, in place."""
    result.strength = compute_security_strength(result, policy.security_strength())

    if result.dane_downgrade:
        result.findings.append(Finding(
            "DANE-TLS-UNAVAILABLE", Severity.HIGH, "TLSA record published but no usable TLS",
            f"{result.host}:{result.port} publishes a DNSSEC-authenticated TLSA record, which "
            "makes TLS mandatory (RFC 7672), but the service presented no usable TLS: STARTTLS was "
            "stripped or refused, the handshake failed, or the port is unreachable. A peer that "
            "enforces DANE cannot connect, and a downgrade to cleartext is exactly the attack DANE "
            "exists to stop.",
            remediation="Offer working TLS on this service, or withdraw the TLSA record if the "
            "service is retired."))

    if not any(support.supported for support in result.protocols):
        if result.reachable and result.starttls_advertised is False:
            result.grade = "F"
            result.verdict = Verdict.INSECURE
            result.findings.append(
                Finding(
                    id="NO-STARTTLS",
                    severity=Severity.HIGH,
                    title="No STARTTLS",
                    description="The service advertises no STARTTLS: mail is carried in the clear.",
                    remediation="Enable STARTTLS on this service.",
                )
            )
        elif result.starttls_advertised and result.starttls_accepted is False:
            result.grade = "F"
            result.verdict = Verdict.INSECURE
            result.findings.append(
                Finding(
                    id="STARTTLS-BROKEN",
                    severity=Severity.HIGH,
                    title="STARTTLS advertised but not accepted",
                    description="The service advertises STARTTLS but rejects the command, so mail "
                                "cannot be secured and is carried in the clear.",
                    remediation="Fix the STARTTLS handler on this service.",
                )
            )
        else:
            result.verdict = Verdict.ERROR if not result.reachable else Verdict.UNKNOWN
        return

    classes = _classify(result, policy)
    result.classes = classes
    breakdown = _score(classes, policy)
    grade = policy.grade_for(breakdown.base_score)
    caps = _caps(result, classes, policy)
    for name in caps:
        grade = policy.worse_grade(grade, policy.grade_caps()[name])
    breakdown.applied_caps = caps
    result.score = breakdown
    result.grade = grade
    result.verdict = _verdict(classes)
    # A grade cap can force F on an endpoint whose algorithm classes are only WEAK (or better):
    # an unauthenticated certificate (certificate_invalid) or no modern TLS (no_tls12_or_higher)
    # both cap to F without an insecure-category algorithm. The verdict must not then read milder
    # than the grade -- an F service is insecure, and the machine-readable signal CI gates on
    # (--fail-on-insecure) has to say so, matching the F/INSECURE the cleartext paths hard-set.
    if grade == "F" and result.verdict in (Verdict.SECURE, Verdict.ACCEPTABLE, Verdict.WEAK):
        result.verdict = Verdict.INSECURE
    result.findings.extend(_findings(classes))
    result.findings.extend(_caa_findings(result.caa, result.certificate))
    result.findings.extend(_stapling_findings(result))
    result.findings.extend(_feature_findings(result.features))
    result.findings.extend(_cleartext_auth_findings(result))
    result.findings.extend(_weak_sasl_findings(result))
    result.findings.extend(_certificate_findings(result.certificate))
    result.findings.extend(_dane_findings(result.dane, result.port))
    result.findings.extend(_sslv2_findings(result))
    # The active probes (run inside scan_endpoint) append the vulnerabilities they CONFIRM --
    # Heartbleed, ROBOT, Logjam, insecure renegotiation, open relay, ... -- to
    # result.vulnerabilities before grading. evaluate() returns the ones derivable from the
    # handshake data alone (DROWN, POODLE, RC4, ...); the two sets never share an id (probe
    # confirmation vs passive detection are disjoint by construction, guarded by a test), so
    # extend keeps both. Assigning evaluate()'s result -- as this once did -- silently dropped
    # every probe-confirmed finding, so a Logjam the DH probe had just proved never reached the
    # report.
    result.vulnerabilities.extend(vulnerabilities.evaluate(result, policy.vulnerabilities()))

