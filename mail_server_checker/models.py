"""Data structures shared by the scanner, the analyser and the reporters.

Everything here is a plain dataclass so a scan result can be turned into JSON
without custom serialisation logic scattered around the code base. The shapes are
specific to the subject: TLS and mail.

This file currently holds the **TLS/PKI-shared types** -- the ones the ported
``tls/`` engine and ``pki/`` certificate stack need. They are copied verbatim
from the web sibling (a certificate is a certificate, a cipher suite is a cipher
suite), so they are kept in sync with it. The mail-domain types (the per-target
scan result, and the SPF/DKIM/DMARC/DANE/MTA-STS/TLS-RPT records) are added as
those layers land.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional, Tuple

# --------------------------------------------------------------------------- #
# Enumerations
# --------------------------------------------------------------------------- #


class PostQuantumStatus(str, Enum):
    """Post-quantum readiness of the key-exchange offer.

    Determined from the key-exchange groups a server accepts: a hybrid group
    such as ``X25519MLKEM768`` is what makes a TLS 1.3 handshake quantum-safe.
    """

    ENFORCED = "enforced"
    """Every key-exchange group offered is a post-quantum hybrid."""

    READY = "ready"
    """At least one post-quantum hybrid group is offered."""

    NOT_READY = "not-ready"
    """No post-quantum key exchange is offered."""

    UNKNOWN = "unknown"
    """The key-exchange offer could not be retrieved."""


class TlsCompressionStatus(str, Enum):
    """Whether TLS-level compression is enabled.

    The safe answer is simply "off": TLS compression is the CRIME
    side channel, and every current recommendation is to disable it.
    """

    DISABLED = "disabled"
    """No TLS compression method other than null was negotiated."""
    ENABLED = "enabled"
    """The server agreed to compress, exposing the CRIME side channel."""
    UNKNOWN = "unknown"


class TrustStatus(str, Enum):
    """Whether the presented certificate chain builds to a trusted root."""

    TRUSTED = "trusted"
    UNTRUSTED = "untrusted"
    """A chain was built, but not to any root in the trust store."""
    SELF_SIGNED = "self-signed"
    EXPIRED = "expired"
    """The chain reaches a trusted root, but a certificate in that path has expired."""
    NOT_YET_VALID = "not-yet-valid"
    """The chain reaches a trusted root, but a certificate in that path is not yet valid."""
    HOSTNAME_MISMATCH = "hostname-mismatch"
    INCOMPLETE = "incomplete"
    """The server did not send enough of the chain to build a path."""
    NOT_CHECKED = "not-checked"
    UNKNOWN = "unknown"


class Category(str, Enum):
    """Security classification of a single algorithm, version or property."""

    RECOMMENDED = "recommended"
    ACCEPTABLE = "acceptable"
    WEAK = "weak"
    INSECURE = "insecure"
    INFORMATIONAL = "informational"
    UNKNOWN = "unknown"


#: Ordering from best to worst, used to compute "the worst thing on offer".
CATEGORY_ORDER: List[Category] = [
    Category.RECOMMENDED,
    Category.ACCEPTABLE,
    Category.WEAK,
    Category.INSECURE,
]


class Severity(str, Enum):
    """Severity of a finding."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class ComplianceStatus(str, Enum):
    """Whether a service meets a published compliance profile."""

    PASS = "pass"
    FAIL = "fail"
    NOT_ASSESSED = "not-assessed"
    """The profile requires data the scan did not collect: not a pass, not a failure."""


@dataclass
class ComplianceViolation:
    """One requirement a service failed to meet."""

    algorithm_class: str
    """The class of the offending item: protocol/cipher/group/signature/certificate/strength,
    or (for a policy-conformance profile) the local class key."""
    subject: str
    """The offending value, e.g. a cipher-suite name or ``RSA 1024-bit``."""
    reason: str


@dataclass
class ComplianceResult:
    """A service measured against one published profile."""

    profile_id: str
    name: str
    authority: str
    reference: str
    edition: str = ""
    url: str = ""
    summary: str = ""
    notes: str = ""
    kind: str = "algorithm-strength"
    status: ComplianceStatus = ComplianceStatus.NOT_ASSESSED
    violations: List[ComplianceViolation] = field(default_factory=list)
    unverified: List[str] = field(default_factory=list)
    """Requirements that could not be judged (non-empty means NOT_ASSESSED, never PASS)."""


class Verdict(str, Enum):
    """Overall judgement for a scanned mail service."""

    SECURE = "secure"
    ACCEPTABLE = "acceptable"
    WEAK = "weak"
    INSECURE = "insecure"
    UNKNOWN = "unknown"
    """Reached the server, but the policy could not classify anything it offers."""
    ERROR = "error"


#: Algorithm classes, in report order.
_CLASS_LABELS = {
    "protocol": "Protocol versions",
    "cipher": "Cipher suites",
    "group": "Key-exchange groups",
    "signature": "Signature algorithms",
    "certificate": "Certificate",
    "compression": "Compression",
}

ALGORITHM_CLASSES: List[str] = list(_CLASS_LABELS)


def class_label(algorithm_class: str) -> str:
    """The human-readable label for one of :data:`ALGORITHM_CLASSES`."""
    return _CLASS_LABELS[algorithm_class]


# --------------------------------------------------------------------------- #
# TLS offer
# --------------------------------------------------------------------------- #


@dataclass
class ProtocolSupport:
    """Whether the server accepts one protocol version."""

    name: str
    """Human-readable, e.g. ``TLS 1.2``."""
    id: str
    """Stable identifier used by the policy, e.g. ``tls1_2``."""
    supported: bool = False
    error: Optional[str] = None
    """Why support could not be determined, when it could not."""


@dataclass
class CipherSuite:
    """A cipher suite the server accepts."""

    name: str
    """IANA or OpenSSL name, e.g. ``TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256``."""
    id: str = ""
    """Wire identifier as hex, e.g. ``0xC02F``."""
    protocols: List[str] = field(default_factory=list)
    """The protocol version ids under which the suite was accepted."""


@dataclass
class KeyExchangeGroup:
    """A key-exchange group (named curve or finite-field group) the server accepts."""

    name: str
    """e.g. ``x25519``, ``secp256r1``, ``ffdhe2048``, ``X25519MLKEM768``."""
    id: Optional[int] = None
    """The IANA NamedGroup code point, when known."""
    bits: Optional[int] = None
    """Approximate security strength in bits, for the strength calculation."""
    protocols: List[str] = field(default_factory=list)


# --------------------------------------------------------------------------- #
# Certificates
# --------------------------------------------------------------------------- #


@dataclass
class RevocationStatus:
    """Result of checking whether the leaf certificate has been revoked."""

    checked: bool = False
    ocsp: str = ""
    """``good``, ``revoked``, ``unknown``, ``stapled`` or empty when not asked."""
    crl: str = ""
    error: Optional[str] = None


@dataclass
class CertificateInfo:
    """Fields extracted from one X.509 certificate in the chain."""

    subject: str = ""
    issuer: str = ""
    serial: str = ""
    sans: List[str] = field(default_factory=list)
    has_san: bool = False
    """Whether a subjectAltName extension is present at all -- even one that carries no
    ``dNSName``. RFC 6125 6.4.4: once a SAN is present the subject CN must be ignored for
    hostname matching, so this distinguishes "no SAN" (CN fallback allowed) from "a SAN with
    no dNSName" (no match)."""
    key_type: str = ""
    """``RSA``, ``EC`` or ``Ed25519``."""
    key_bits: Optional[int] = None
    curve: str = ""
    """The named curve for an EC key, e.g. ``P-256``."""
    roca_vulnerable: bool = False
    """Whether an RSA key bears the ROCA fingerprint (CVE-2017-15361): its private key is
    recoverable by a Coppersmith attack, so the certificate is effectively compromised."""
    signature_algorithm: str = ""
    not_before: Optional[int] = None
    """Validity start, as Unix time."""
    not_after: Optional[int] = None
    """Validity end, as Unix time."""
    is_self_signed: bool = False
    is_ca: bool = False
    path_length: Optional[int] = None
    """BasicConstraints pathLenConstraint: how many CA certificates may follow this one
    in a path (RFC 5280 4.2.1.9). ``None`` when the constraint is absent."""
    key_cert_sign: Optional[bool] = None
    """Whether KeyUsage asserts keyCertSign -- required of a CA that signs certificates
    when the extension is present. ``None`` when there is no KeyUsage extension."""
    extended_key_usages: List[str] = field(default_factory=list)
    """ExtendedKeyUsage purposes, by name where known (``serverAuth``, ``clientAuth``,
    ``anyExtendedKeyUsage``...) and dotted OID otherwise. Empty when the extension is
    absent -- which RFC 5280 reads as unrestricted."""
    fingerprint_sha256: str = ""
    sct_count: int = 0
    """Embedded signed certificate timestamps (Certificate Transparency)."""
    verified_scts: int = 0
    """How many of those SCTs cryptographically verify against a known CT log."""
    sct_logs: List[str] = field(default_factory=list)
    """The distinct CT logs whose signature over an embedded SCT verified."""
    ocsp_must_staple: bool = False
    ocsp_url: str = ""
    """The OCSP responder URL from the Authority Information Access extension."""
    ca_issuers_url: str = ""
    """The caIssuers URL from the Authority Information Access extension: where the
    issuer's certificate can be fetched to complete a chain the server left short."""
    crl_urls: List[str] = field(default_factory=list)
    """CRL distribution point URLs, where a revocation list can be fetched."""

    def is_expired(self, now: float) -> bool:
        return self.not_after is not None and self.not_after < now

    def is_not_yet_valid(self, now: float) -> bool:
        return self.not_before is not None and self.not_before > now

    def days_until_expiry(self, now: float) -> Optional[int]:
        if self.not_after is None:
            return None
        return int((self.not_after - now) // 86400)


@dataclass
class CertificateChain:
    """The certificate chain the server presented, and what was made of it."""

    certificates: List[CertificateInfo] = field(default_factory=list)
    trust: TrustStatus = TrustStatus.UNKNOWN
    hostname_matches: Optional[bool] = None
    """Whether the leaf's names cover the target host; ``None`` when not checked."""
    complete: Optional[bool] = None
    """Whether the chain builds to a trusted root; ``None`` when not checked."""
    signatures_valid: Optional[bool] = None
    """Whether every presented link's signature verifies (each cert signed by the
    next, a self-signed one by itself). ``None`` when not checkable -- an
    algorithm not handled, or no issuer present without a trust store."""
    signature_note: str = ""
    revocation: Optional[RevocationStatus] = None
    stapled_ocsp: str = ""
    """The authenticated status of an OCSP response the server stapled to its certificate:
    ``good``/``revoked``/``unknown`` when the staple verifies, ``invalid`` when one was
    stapled but is not authentic or is stale, empty when none was stapled."""
    aia_completed: bool = False
    """Whether a missing intermediate had to be fetched via the AIA caIssuers URL to
    build the chain: the server presented an incomplete chain (RFC 5280 4.2.2.1)."""
    error: Optional[str] = None

    @property
    def leaf(self) -> Optional[CertificateInfo]:
        """The end-entity certificate, which the server sends first."""
        return self.certificates[0] if self.certificates else None


# --------------------------------------------------------------------------- #
# Targets
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class MailTarget:
    """A target the user asked to audit.

    ``discover_mx`` True means ``host`` is a mail **domain**: the scanner resolves its
    MX hosts and evaluates the policy the domain publishes (SPF, DKIM, DMARC, MTA-STS,
    TLS-RPT), probing each exchanger on ``ports``. False means ``host`` is a specific
    server (or IP literal) to probe directly on ``ports`` -- no MX discovery and no
    domain-level policy (though DANE, keyed by the host, is still checked).
    """

    raw: str
    """Exactly what the user typed, for messages and de-duplication provenance."""
    host: str
    """The mail domain (when ``discover_mx``) or the specific host / IP literal."""
    discover_mx: bool
    ports: Tuple[int, ...]
    """The ports to probe -- per discovered MX host when ``discover_mx``."""
    label: Optional[str] = None
    source: Optional[str] = None


# --------------------------------------------------------------------------- #
# DNS: mail routing (MX) and DANE/TLSA
# --------------------------------------------------------------------------- #


def is_ip_literal(host: str) -> bool:
    """Whether ``host`` is a numeric IPv4 or IPv6 address rather than a name.

    It matters because the mail-security layer (MX, SPF, DKIM, DMARC, DANE,
    MTA-STS) is keyed by a domain *name*: a bare address literal has none, so
    those lookups are skipped rather than attempted.
    """
    import ipaddress

    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


@dataclass
class MxRecord:
    """One MX record (RFC 5321 5.1): a mail exchanger the domain routes mail to."""

    preference: int
    """Lower is tried first; the sending MTA orders the exchangers by this value."""
    exchange: str
    """The mail host's domain name, e.g. ``mx1.example.com``."""


@dataclass
class TlsaRecord:
    """One TLSA DNS record (RFC 6698 2.1): a DANE binding for the endpoint's cert."""

    usage: int
    selector: int
    matching: int
    data: bytes


@dataclass
class DaneInfo:
    """The DANE/TLSA policy at ``_<port>._tcp.<host>``, and the chain's compliance.

    ``matches`` is True when the presented chain satisfies a TLSA record (any usage,
    selector or matching type -- RFC 6698 2.1), False when a record that can be fully
    evaluated contradicts the chain and none matches (a violation), and None when there
    are no records, or none could be evaluated (unknown fields, or a required PKIX
    check that was not run).

    For SMTP this is the heart of DANE-for-SMTP (RFC 7672): a signed TLSA record at
    ``_25._tcp.<mx-host>`` is what lets a sending MTA require authenticated TLS to that
    exchanger instead of falling back to cleartext.
    """

    records: List[TlsaRecord] = field(default_factory=list)
    matches: Optional[bool] = None
    dnssec_validated: Optional[bool] = None
    """Whether the TLSA record is authenticated by DNSSEC to the root key. ``None`` when
    there are no records to validate; ``False`` means the pin is present but unauthenticated
    (spoofable), so a DANE match cannot be trusted; ``True`` means the pin is genuine."""
    error: Optional[str] = None


@dataclass
class CaaRecord:
    """One CAA DNS record (RFC 8659): a policy on who may issue certificates for the name."""

    flags: int
    tag: str
    value: str


@dataclass
class CaaInfo:
    """The CAA records a mail host publishes -- which CAs it authorises to issue its cert.

    ``records`` empty with no ``error`` means the host publishes no CAA at all, so any CA may
    issue. A bare-IP target has no CAA and is not queried. CAA governs certificate issuance,
    so for a mail exchanger it is keyed by the MX host name whose certificate is served.
    """

    records: List[CaaRecord] = field(default_factory=list)
    error: Optional[str] = None
    dnssec_validated: Optional[bool] = None
    """Records present and DNSSEC-authentic to the root (``None`` when none were queried);
    ``False`` means a policy is published but unauthenticated, so it is spoofable toward a CA
    at issuance time and cannot be relied on."""


# --------------------------------------------------------------------------- #
# Assessment
# --------------------------------------------------------------------------- #


@dataclass
class AlgorithmAssessment:
    """One offered algorithm, version or property, classified against the policy."""

    name: str
    category: Category = Category.UNKNOWN
    tags: List[str] = field(default_factory=list)
    notes: str = ""
    score: Optional[int] = None


@dataclass
class ClassAssessment:
    """All entries offered for a single algorithm class."""

    key: str
    label: str
    algorithms: List[AlgorithmAssessment] = field(default_factory=list)
    score: Optional[int] = None
    worst_category: Optional[Category] = None
    preferred: Optional[str] = None
    """The server's first choice, which is what a permissive client negotiates."""


@dataclass
class Finding:
    """An actionable issue detected on a server or a domain."""

    id: str
    severity: Severity
    title: str
    description: str
    remediation: str = ""
    items: List[str] = field(default_factory=list)
    references: List[str] = field(default_factory=list)


@dataclass
class VulnerabilityMatch:
    """One known vulnerability a server matched, and what showed it."""

    id: str
    name: str
    severity: Severity
    description: str = ""
    remediation: str = ""
    references: List[str] = field(default_factory=list)
    evidence: List[str] = field(default_factory=list)


@dataclass
class ScoreBreakdown:
    """How the final score was reached, so the grade can be justified."""

    class_scores: Dict[str, Optional[int]] = field(default_factory=dict)
    class_weights: Dict[str, int] = field(default_factory=dict)
    total_weight: int = 0
    base_score: int = 0
    applied_caps: List[str] = field(default_factory=list)
    final_score: int = 0


@dataclass
class SecurityStrength:
    """Effective security strength of a server, per NIST SP 800-57."""

    effective_bits: Optional[int] = None
    level_id: str = "unknown"
    level_label: str = "Unknown"
    level_description: str = ""
    per_class: Dict[str, Optional[int]] = field(default_factory=dict)
    limiting: List[str] = field(default_factory=list)
    """The algorithms that hold the effective strength down."""
    reference: str = ""


# --------------------------------------------------------------------------- #
# Mail DNS policies (SPF, DMARC, TLS-RPT)
# --------------------------------------------------------------------------- #


@dataclass
class SpfPolicy:
    """A domain's SPF record (RFC 7208): which hosts may send mail as the domain."""

    present: bool = False
    record: str = ""
    all_qualifier: str = ""
    """The qualifier on the ``all`` mechanism: ``-`` hardfail (strict), ``~`` softfail,
    ``?`` neutral, ``+`` pass-anything (dangerous), or empty when there is no ``all``."""
    lookup_count: int = 0
    """DNS-lookup mechanisms named directly in this record (include/a/mx/ptr/exists).
    RFC 7208 4.6.4 caps the *recursive* total at 10; this counts the direct terms."""
    recursive_lookups: Optional[int] = None
    """DNS-lookup terms across the record and every ``include``/``redirect`` it pulls in
    (RFC 7208 4.6.4). ``None`` when the includes were not expanded (a parse-only view)."""
    exceeds_lookup_limit: bool = False
    """The recursive lookup total is over 10, so SPF evaluation returns permerror."""
    uses_ptr: bool = False
    """Whether the record uses the ``ptr`` mechanism, deprecated by RFC 7208 4.6.4/5.5."""
    multiple_records: bool = False
    """More than one SPF record: a permerror -- senders cannot tell which applies."""
    broken_includes: Tuple[str, ...] = ()
    """``include``/``redirect`` targets that resolve but publish no SPF record: each is a
    permerror (RFC 7208 5.2/6.1), so the whole SPF evaluation fails."""
    error: Optional[str] = None


@dataclass
class DmarcPolicy:
    """A domain's DMARC record (RFC 7489, at ``_dmarc.<domain>``): what to do with mail
    that fails SPF and DKIM alignment, and where to send reports."""

    present: bool = False
    record: str = ""
    policy: str = ""
    """``none`` (monitor only), ``quarantine`` or ``reject`` (the enforcing policies)."""
    subdomain_policy: str = ""
    """``sp=`` -- the policy for subdomains, when it differs from ``p=``."""
    pct: Optional[int] = None
    """``pct=`` -- the percentage of mail the policy is applied to (default 100)."""
    aspf: str = ""
    adkim: str = ""
    rua: Tuple[str, ...] = ()
    """Aggregate-report destinations (``rua=``)."""
    multiple_records: bool = False
    """More than one DMARC record: a permerror -- receivers apply no DMARC (RFC 7489 6.6.3)."""
    error: Optional[str] = None


@dataclass
class TlsRptPolicy:
    """A domain's SMTP TLS Reporting record (RFC 8460, at ``_smtp._tls.<domain>``):
    where to send reports about TLS failures delivering to the domain."""

    present: bool = False
    multiple_records: bool = False
    """More than one ``v=TLSRPTv1`` record: RFC 8460 3 makes senders assume no TLS-RPT at all."""
    record: str = ""
    rua: Tuple[str, ...] = ()
    """Report destinations (``rua=``): ``mailto:`` or ``https:`` URIs."""
    error: Optional[str] = None


@dataclass
class DkimKey:
    """A DKIM public key (RFC 6376) found at ``<selector>._domainkey.<domain>``.

    DKIM selectors are not discoverable from DNS alone -- they appear in the
    DKIM-Signature header of signed mail -- so the scanner probes a list of common
    ones; ``selector`` is which one this key was found under. A weak or revoked key
    is what makes a signature forgeable or absent.
    """

    selector: str
    present: bool = False
    record: str = ""
    key_type: str = ""
    """``RSA`` or ``Ed25519`` (RFC 8463)."""
    key_bits: Optional[int] = None
    """RSA modulus size, or 256 for Ed25519. RFC 8301 sets the RSA floor at 1024
    and recommends 2048."""
    hash_algorithms: Tuple[str, ...] = ()
    """The ``h=`` tag: the hash algorithms the key may be used with (lower-cased), or
    empty when the tag is absent (RFC 6376 defaults to allowing all). RFC 8301 forbids
    ``rsa-sha1``, so a key that offers only ``sha1``/``md5`` is effectively weak."""
    revoked: bool = False
    """An empty ``p=`` revokes the key (RFC 6376 3.6.1)."""
    testing: bool = False
    """``t=y``: the domain is testing DKIM, and receivers must not treat a failure
    as a signal."""
    error: Optional[str] = None


@dataclass
class MtaStsPolicy:
    """A domain's MTA-STS policy (RFC 8461): a commitment to authenticated TLS for
    inbound mail, published in DNS *and* over HTTPS so it cannot be stripped in DNS.

    ``present`` is whether the ``_mta-sts`` TXT record exists; ``policy_fetched`` is
    whether the HTTPS policy at ``https://mta-sts.<domain>/.well-known/mta-sts.txt``
    was retrieved. ``mode`` is the enforcement level: ``enforce`` (a failing TLS
    delivery is refused), ``testing`` (report only) or ``none`` (withdrawn).
    """

    present: bool = False
    multiple_records: bool = False
    """More than one ``v=STSv1`` TXT record: RFC 8461 3.1 makes senders assume no policy at all."""
    id: str = ""
    policy_fetched: bool = False
    valid: bool = False
    """Whether the fetched policy body is well-formed (RFC 8461 3.2: version STSv1, a valid mode,
    a positive max_age, and at least one mx when the mode applies TLS). A malformed policy is not
    applied by a conforming sender, so it must not read as authentically enforcing."""
    mode: str = ""
    mx: Tuple[str, ...] = ()
    """The MX host patterns the policy authorises (e.g. ``*.example.com``)."""
    max_age: Optional[int] = None
    error: Optional[str] = None


@dataclass
class BimiPolicy:
    """A domain's BIMI record (at ``default._bimi.<domain>``): where a mail client can
    fetch the domain's brand logo, and -- with a Verified Mark Certificate -- proof that
    the logo is really the domain's. BIMI only takes effect on top of an *enforced* DMARC
    policy (quarantine or reject), so a BIMI record without one displays nothing.
    """

    present: bool = False
    record: str = ""
    location: str = ""
    """The ``l=`` URL of the SVG logo (empty for a self-asserting or declined record)."""
    authority: str = ""
    """The ``a=`` URL of the Verified Mark Certificate (VMC), when the mark is verified."""
    error: Optional[str] = None


@dataclass
class DomainPolicies:
    """The mail-security policy a domain publishes in DNS (and, for MTA-STS, over HTTPS).

    Only the domain-level layer; the per-server TLS observations live on each
    :class:`EndpointResult`.
    """

    spf: Optional[SpfPolicy] = None
    dmarc: Optional[DmarcPolicy] = None
    tlsrpt: Optional[TlsRptPolicy] = None
    mtasts: Optional[MtaStsPolicy] = None
    dkim: List[DkimKey] = field(default_factory=list)
    """The DKIM keys found by probing common selectors (best-effort discovery)."""
    bimi: Optional[BimiPolicy] = None


# --------------------------------------------------------------------------- #
# Scan result
# --------------------------------------------------------------------------- #


@dataclass
class TlsFeatures:
    """Handshake-level TLS properties that are not algorithm choices.

    Each ``bool`` is ``None`` when the scan did not establish it, so "off" and "not
    measured" stay distinct -- reporting the second as the first is exactly the silent
    false negative this tool is built to avoid. Every probe runs over the service's own
    transport, so these hold for a STARTTLS port too, not only an implicit-TLS one.
    """

    secure_renegotiation: Optional[bool] = None
    """Whether a 1.2 server supports RFC 5746 secure renegotiation; ``False`` exposes the
    CVE-2009-3555 plaintext-injection hole if it renegotiates at all."""
    extended_master_secret: Optional[bool] = None
    """Whether a 1.2 server supports the extended master secret (RFC 7627), closing the
    Triple Handshake attack."""
    encrypt_then_mac: Optional[bool] = None
    """Whether a 1.2 server hardens its CBC suites with Encrypt-then-MAC (RFC 7366);
    ``False`` is the MAC-then-encrypt that Lucky13 targets, ``None`` when no CBC suite was
    negotiated (AEAD-only or not 1.2, so it does not apply)."""
    fallback_scsv: Optional[bool] = None
    """Whether the server honours TLS_FALLBACK_SCSV (RFC 7507) downgrade protection."""
    downgrade_sentinel: Optional[bool] = None
    """Whether a 1.3-capable server writes the RFC 8446 4.1.3 downgrade sentinel on a 1.2
    negotiation; ``False`` lets a downgrade to 1.2 go unseen by a 1.3 client."""
    enforces_cipher_preference: Optional[bool] = None
    """Whether the 1.2 server imposes its own cipher order (True) or takes the client's
    (False, which lets a steered client be pulled to the weakest shared suite)."""
    session_resumption_id: Optional[bool] = None
    session_resumption_ticket: Optional[bool] = None
    grease_tolerant: Optional[bool] = None
    """Whether the server ignores GREASE values (RFC 8701); ``False`` risks breaking as TLS
    grows."""
    client_cert_requested: Optional[bool] = None
    """Whether the service asks the client for a certificate (mutual TLS)."""
    client_cert_required: Optional[bool] = None
    """Whether it *rejects* a certificate-less handshake (enforced mTLS), vs merely asking;
    ``None`` when no certificate was requested or enforcement could not be determined."""
    ocsp_stapling: Optional[bool] = None
    """Whether the service stapled an OCSP response (RFC 6066); the response's authenticated
    status is on the certificate chain's ``stapled_ocsp``."""
    compression: TlsCompressionStatus = TlsCompressionStatus.UNKNOWN
    """Whether TLS-level compression is on -- the CRIME channel (``ENABLED`` is a finding)."""
    early_data: Optional[bool] = None
    """Whether the TLS 1.3 service offers 0-RTT early data -- a replay surface (RFC 8446 8)."""


@dataclass
class EndpointResult:
    """What one mail service (a host on a port) offered when probed."""

    host: str
    port: int
    protocol: str
    """``smtp``, ``imap`` or ``pop3``, from the well-known port."""
    implicit_tls: bool
    """True for a port that is TLS from the first byte (465/993/995); False for one
    that upgrades in place with STARTTLS."""
    reachable: bool = False
    error: Optional[str] = None
    banner: str = ""
    """The plaintext greeting, for a STARTTLS service."""
    capabilities: Tuple[str, ...] = ()
    auth_mechanisms: Tuple[str, ...] = ()
    """The SASL mechanisms the service advertised (upper-cased), for a STARTTLS service."""
    starttls_advertised: Optional[bool] = None
    """Whether the service advertised the STARTTLS/STLS upgrade. ``None`` for an
    implicit-TLS port, where TLS needs no advertising."""
    starttls_accepted: Optional[bool] = None
    protocols: List[ProtocolSupport] = field(default_factory=list)
    cipher_suites: List[CipherSuite] = field(default_factory=list)
    groups: List[KeyExchangeGroup] = field(default_factory=list)
    """The TLS 1.3 key-exchange groups offered (empty when the server has no TLS 1.3)."""
    post_quantum: PostQuantumStatus = PostQuantumStatus.UNKNOWN
    signature_algorithms: List[str] = field(default_factory=list)
    """The TLS 1.3 signature schemes the certificate key will sign with."""
    certificate: Optional[CertificateChain] = None
    dane: Optional[DaneInfo] = None
    dane_downgrade: bool = False
    """A DNSSEC-authenticated TLSA record is published for this service, but it presented no
    usable TLS (STARTTLS stripped/refused, handshake failed, or unreachable) -- a DANE downgrade
    (RFC 7672 makes TLS mandatory once a TLSA record exists)."""
    caa: Optional[CaaInfo] = None
    """The CAA policy at the MX host: which CAs may issue its certificate (RFC 8659)."""
    features: Optional[TlsFeatures] = None
    """Handshake features: secure renegotiation, EMS, EtM, downgrade protection, cipher
    preference, resumption, GREASE tolerance, OCSP stapling and TLS compression."""
    sslv2_export_ciphers: bool = False
    """The SSL 2.0 SERVER-HELLO offered 40-bit export ciphers, making DROWN practical."""
    grade: str = ""
    """The letter grade for the transport, A+ down to F."""
    verdict: Verdict = Verdict.UNKNOWN
    strength: Optional[SecurityStrength] = None
    score: Optional[ScoreBreakdown] = None
    classes: List[ClassAssessment] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    vulnerabilities: List[VulnerabilityMatch] = field(default_factory=list)
    compliance: List[ComplianceResult] = field(default_factory=list)
    """This service measured against each selected compliance profile (RFC-neutral: the
    crypto/TLS layer against Mozilla, BSI, PCI, NIST, ... -- see :mod:`compliance`)."""


@dataclass
class MailTargetResult:
    """The audit of one target: its mail exchangers and each service found on them."""

    target: MailTarget
    mx_records: List[MxRecord] = field(default_factory=list)
    """The MX records discovered, when the target was a domain."""
    endpoints: List[EndpointResult] = field(default_factory=list)
    policies: Optional[DomainPolicies] = None
    """The domain-level mail policy (SPF, DMARC, TLS-RPT...), for a domain target."""
    findings: List[Finding] = field(default_factory=list)
    """Domain-level findings from the policy (weak DMARC, no MTA-STS...)."""
    compliance: List[ComplianceResult] = field(default_factory=list)
    """The domain measured against each mail-conformance profile (SPF/DKIM/DMARC/DANE...),
    the domain-level counterpart of :attr:`EndpointResult.compliance`."""
    error: Optional[str] = None


@dataclass
class MailScanReport:
    """Every target's result from one run."""

    results: List[MailTargetResult] = field(default_factory=list)
