"""Data structures shared by the scanner, the analyser and the reporters.

Everything here is a plain dataclass so a scan result can be turned into JSON
without custom serialisation logic scattered around the code base. The shapes are
specific to the subject: TLS and mail.

This file currently holds the **TLS/PKI-shared types** -- the ones the
``tls/`` engine and ``pki/`` certificate stack need. The mail-domain types (the
per-target scan result, and the SPF/DKIM/DMARC/DANE/MTA-STS/TLS-RPT records) are
added as those layers land.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Dict, List, Optional, Tuple

#: The version of the serialised report shape (the JSON ``schema_version`` key).
#:
#: It exists so a reader can tell a document it understands from one it does not. Version 1
#: is the first that carries the key at all; a document **without** it was written before the
#: schema was versioned, and is read as version 0 -- the same shape minus whatever has been
#: added since, which the reanalysis declares field by field rather than assume. A document
#: declaring anything else is refused, because a newer writer may mean a field differently,
#: and re-judging it as if it did not would be a quiet wrong answer.
SCHEMA_VERSION = 1

#: How the engine's text of a target whose scan raised begins: ``<this> <target>: <what the
#: exception said>`` (a report of an older version wrote it in parentheses, after the name of
#: the exception's class). Every format says it as ``rep.terr.internal``, the target named and
#: the rest left to ``error_detail`` (R21-03, R23-mail-13).
INTERNAL_ERROR = "internal error while scanning"

#: How the error of a target that could not be understood begins: ``<this>: <why>``. It is
#: in the report as a target not scanned, translated in every format (``rep.terr``).
INVALID_TARGET = "invalid target"


def now_iso() -> str:
    """The present moment, ISO-8601 in UTC and to the second.

    One spelling for the two places that stamp a time -- the report a scan produces and
    the rolling history -- so a stored report and its history line agree on the format,
    and a reanalysis reading the stamp back knows exactly what it is reading.
    """
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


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
    UNVERIFIABLE = "unverifiable"
    """A path toward a trusted root exists, but a link uses a signature algorithm this tool
    does not verify (Ed448, DSA...): neither proven nor disproven -- never read as trusted."""
    UNKNOWN = "unknown"


class Category(str, Enum):
    """Security classification of a single algorithm, version or property."""

    RECOMMENDED = "recommended"
    ACCEPTABLE = "acceptable"
    WEAK = "weak"
    INSECURE = "insecure"
    INFORMATIONAL = "informational"
    UNKNOWN = "unknown"


#: Why an active probe asked nothing (:attr:`EndpointResult.probes_not_tested`).
PROBE_NOT_TESTED_REASONS = ("handshake", "cut", "version", "client-certificate")

#: The active probes that can be left untested, in the order the reports list them.
UNTESTED_PROBES = ("heartbleed", "ccs-injection", "robot", "renegotiation", "starttls-injection")

#: Why the SASL mechanisms inside TLS were not read (:attr:`EndpointResult.tls_auth_unread`):
#: ``handshake`` -- the tool's own client could not complete the handshake (it speaks only
#: ECDHE with AES-GCM; a server with only CBC suites, for instance); ``refused`` -- the server
#: refused the capability command inside TLS, or did not answer it properly (a 4xx/5xx, an SMTP
#: server enforcing greeting synchronisation); ``network`` -- the connection was lost (the scan
#: is then also marked incomplete). Set only when the service has TLS and no mechanism was
#: read. A report shows any other value (one written by a newer version) as "other".
TLS_AUTH_UNREAD_REASONS = ("handshake", "refused", "network", "too-long", "client-certificate")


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


#: Worst-first severity order: the one ordering every report shows findings in.
SEVERITY_ORDER: List[Severity] = [
    Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO,
]


def severity_rank(severity: Severity) -> int:
    """The position of ``severity`` in :data:`SEVERITY_ORDER` (0 = worst)."""
    return SEVERITY_ORDER.index(severity)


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
    """The class of the offending item: protocol/cipher/group/signature/certificate/strength/
    feature, or (for a policy-conformance profile) the local class key."""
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


#: The protocol versions as a reader knows them, for the prose that names one.
_PROTOCOL_NAMES = {"ssl2": "SSL 2.0", "ssl3": "SSL 3.0", "tls1_0": "TLS 1.0",
                   "tls1_1": "TLS 1.1", "tls1_2": "TLS 1.2", "tls1_3": "TLS 1.3"}


def protocol_name(protocol_id: str) -> str:
    """``tls1_0`` -> ``TLS 1.0``: the policy's identifier as the reader knows the version
    (an identifier it does not know is returned as is)."""
    return _PROTOCOL_NAMES.get(protocol_id, protocol_id)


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
    """Result of checking whether a certificate of the chain has been revoked: the leaf
    (:attr:`CertificateChain.revocation`) or an intermediate
    (:attr:`CertificateChain.intermediate_revocations`, named by ``subject``)."""

    checked: bool = False
    ocsp: str = ""
    """``good``, ``revoked``, ``unknown``, ``stapled`` or empty when not asked."""
    crl: str = ""
    error: Optional[str] = None
    subject: str = ""
    """The intermediate this status is about; empty for the leaf's."""

    def known(self) -> bool:
        """Whether some source settled the status: ``good`` or ``revoked``."""
        return bool({"good", "revoked"} & {self.ocsp, self.crl})


#: The ReasonFlags of RFC 5280 4.2.1.13, by bit (bit 0, ``unused``, is not a reason).
REVOCATION_REASONS = ("keyCompromise", "cACompromise", "affiliationChanged", "superseded",
                      "cessationOfOperation", "certificateHold", "privilegeWithdrawn",
                      "aACompromise")


@dataclass
class CrlDistributionPoint:
    """One CRL distribution point of a certificate (RFC 5280 4.2.1.13)."""

    urls: List[str] = field(default_factory=list)
    """The URIs of its full name, in order: alternatives for the same CRL."""
    reasons: List[str] = field(default_factory=list)
    """The revocation reasons its CRL covers (names of :data:`REVOCATION_REASONS`); empty
    when the point sets none, which means all of them."""
    crl_issuer: bool = False
    """Whether the point names a cRLIssuer: its CRL is signed by another entity (an
    indirect CRL), which this tool does not follow."""


@dataclass
class CertificateInfo:
    """Fields extracted from one X.509 certificate in the chain."""

    subject: str = ""
    issuer: str = ""
    serial: str = ""
    sans: List[str] = field(default_factory=list)
    ip_sans: List[str] = field(default_factory=list)
    """The iPAddress entries of the SAN, as text: what a service scanned by address must
    present (RFC 9525 6.3)."""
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
    rsa_exponent: Optional[int] = None
    """The public exponent of an RSA key. 1 or an even number is not an RSA key at all (with
    e=1 anyone signs as it); FIPS 186-5 A.1.1 asks for an odd 2^16 < e < 2^256."""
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
    key_usages: Optional[List[str]] = None
    """The KeyUsage bits asserted, by name (``digitalSignature``, ``keyEncipherment``...);
    ``None`` when there is no KeyUsage extension, which RFC 5280 reads as unrestricted."""
    extended_key_usages: List[str] = field(default_factory=list)
    """ExtendedKeyUsage purposes, by name where known (``serverAuth``, ``clientAuth``,
    ``anyExtendedKeyUsage``...) and dotted OID otherwise. Empty when the extension is
    absent -- which RFC 5280 reads as unrestricted."""
    unhandled_critical: List[str] = field(default_factory=list)
    """OIDs of extensions marked critical that this tool does not recognise. RFC 5280 4.2: a
    certificate carrying a critical extension the validator cannot process must be rejected, so
    any entry here forces the certification path to UNTRUSTED."""
    fingerprint_sha256: str = ""
    sct_count: int = 0
    """Embedded signed certificate timestamps (Certificate Transparency)."""
    verified_scts: int = 0
    """How many of those SCTs cryptographically verify against a known CT log."""
    sct_logs: List[str] = field(default_factory=list)
    """The distinct CT logs whose signature over an embedded SCT verified."""
    ocsp_must_staple: bool = False
    ocsp_url: str = ""
    """The first OCSP responder URL from the Authority Information Access extension."""
    ocsp_urls: List[str] = field(default_factory=list)
    """Every OCSP responder URL, in the certificate's order: alternatives (RFC 5280 4.2.2.1)."""
    ca_issuers_url: str = ""
    """The first caIssuers URL from the Authority Information Access extension: where the
    issuer's certificate can be fetched to complete a chain the server left short."""
    ca_issuers_urls: List[str] = field(default_factory=list)
    """Every caIssuers URL, in the certificate's order (an ``ldap://`` one beside the
    ``http://`` one is usual): alternatives, tried in turn."""
    crl_urls: List[str] = field(default_factory=list)
    """CRL distribution point URLs, where a revocation list can be fetched."""
    crl_points: List[CrlDistributionPoint] = field(default_factory=list)
    """The distribution points themselves: their URLs, the reasons each covers and
    whether an indirect CRL issuer is named -- what a CRL must match to be used."""
    unreadable_extensions: List[str] = field(default_factory=list)
    """Non-critical extensions (by OID) whose value this parser could not read: ignored, as
    RFC 5280 4.2 lets a client ignore a non-critical extension it does not understand. A
    critical one it cannot read is in :attr:`unhandled_critical` instead."""

    def is_expired(self, now: float) -> bool:
        return self.not_after is not None and self.not_after < now

    def is_not_yet_valid(self, now: float) -> bool:
        return self.not_before is not None and self.not_before > now

    def days_until_expiry(self, now: float) -> Optional[int]:
        if self.not_after is None:
            return None
        return int((self.not_after - now) // 86400)


@dataclass
class SkippedUrls:
    """URLs of one kind a certificate names beyond what the tool fetches: the certificate
    chooses them, so only the first few ``http://`` ones are tried (the rest are said)."""

    kind: str
    """``caIssuers``, ``OCSP`` or ``CRL``."""
    subject: str
    named: int
    """How many ``http://`` URLs of that kind the certificate names."""
    tried: int
    """How many were tried at most: the first ones, in the certificate's order."""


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
    intermediate_revocations: List[RevocationStatus] = field(default_factory=list)
    skipped_urls: List[SkippedUrls] = field(default_factory=list)
    """The AIA/OCSP/CRL URLs left untried past the per-certificate cap, said in the detail."""
    """The revocation status of each presented intermediate that names an OCSP responder or a
    CRL (behind ``--active``), asked of its issuer -- the next presented certificate, or the
    trust store's root when the server does not send it. ``checked`` is False, with the
    reason in ``error``, when the issuer was not at hand to ask."""
    stapled_ocsp: str = ""
    """The authenticated status of an OCSP response the server stapled to its certificate:
    ``good``/``revoked``/``unknown`` when the staple verifies, ``invalid`` when one was
    stapled but is not authentic or is stale, empty when none was stapled."""
    aia_unanswered: bool = False
    """Whether the chain needed an intermediate named by AIA and no URL of it answered: the
    chain is judged as served, and its trust as not measured (``aia``)."""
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
    matched_usages: List[int] = field(default_factory=list)
    """The certificate usages of the records the chain satisfied: a DNSSEC-validated DANE-EE
    (3) match authenticates the server by its key alone, so the certificate's name, dates
    and chain are not what a DANE sender checks (RFC 7671 5.1, RFC 7672 3.1.1)."""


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
    owner: str = ""
    """Where the relevant CAA RRset was found: the host itself or the closest ancestor that
    publishes one (RFC 8659 3)."""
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
    items_detail: List[str] = field(default_factory=list)
    """The engine's own text of each item, where :attr:`items` says them in the report's
    language (a lookup that got no answer: ``SPF (TXT): invalid DNS name ...``); empty when the
    items are already the engine's. The JSON report keeps it beside ``items`` and
    ``--reanalyse`` reads it back, so a report reanalysed in another language says them in
    that language (rules 54 and 56), as it does every ``error`` with its ``error_detail``."""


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
    affects: str = "server"
    """Who the vulnerability is about: ``server`` (the service scanned), ``client`` (the same
    software when it SENDS mail -- reported for awareness) or ``local`` (an attacker who
    already has a shell on the host). Only ``server`` weighs on this service's grade."""
    version_based: bool = False
    """Matched on the software version the greeting announced, not observed on the wire."""
    distribution_checked: bool = False
    """The greeting carried a distribution package revision and it was checked against the
    distribution's own list of fixed versions: the match is not merely version-based."""
    undetermined: bool = False
    """The rule could not be settled with what the scan saw (a distribution package whose
    revision is not in the greeting, a configuration the scan cannot read): reported, and
    weighs nothing."""
    needs: List[str] = field(default_factory=list)
    """What would settle an undetermined match."""

    @property
    def counts_against_the_server(self) -> bool:
        """Whether this match may move the grade, the verdict, ``--fail-on`` and the "fix
        first" list. Undetermined ones do not ("we could not tell" is not a finding), and
        neither do ones about the client side or a local attacker: the report says in so
        many words that they are not about this service."""
        return not self.undetermined and self.affects == "server"


@dataclass
class Recommendation:
    """One line of a ready-to-paste configuration snippet (or DNS record), with the caveat
    the operator must read before applying it.

    ``directive`` is the server directive (``smtpd_tls_protocols``) or, for a DNS record, the
    record owner and type (``_dmarc.example.com TXT``); ``value`` is what to set it to. A
    recommendation with an empty ``directive`` is a comment-only line: advice that has no
    configuration line (a certificate to renew, a stack to upgrade). ``comment`` is always
    translated prose, rendered as ``#`` lines above the directive.
    """

    directive: str
    value: str
    comment: str = ""
    separator: str = " "
    closes: Tuple[str, ...] = ()
    """The findings (and vulnerabilities) this change would close, by id.

    The builder knows which problem it emitted the line for; a report must never guess that
    back from the text. The fleet remediation plan
    (:func:`reporting.common.remediation_plan`) ranks a change by what it closes, so it
    intersects these ids with the issues actually present where the change applies -- an id
    named here that nothing raised simply matches nothing. A change that closes nothing is a
    caveat, not a plan item. Only the first entry of a block carries it (and the comment);
    the lines that follow without a comment continue that block and inherit both.
    """

    def as_config_line(self) -> str:
        """The line to paste, or empty for a comment-only entry.

        ``separator`` is what the target file puts between name and value: Postfix's
        ``main.cf`` and Dovecot both want ``name = value``, while a DNS record is written
        ``owner TYPE value``. Pasting the wrong one is not a cosmetic slip -- Postfix
        rejects ``smtpd_tls_security_level may`` -- so the builder sets it, not the renderer.
        """
        if not self.directive:
            return ""
        return f"{self.directive}{self.separator}{self.value}".rstrip()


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
    level_label: str = "unknown"
    """The level in the policy's words, in lower case as every level standing on its own
    (rule 52); a capital, where one shows, comes from the style sheet."""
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
    passes_everyone: List[str] = field(default_factory=list)
    """The passing terms that authorise any sender without saying ``+all``: an ``ip4``/
    ``ip6`` range wider than a /8 or a /16, or an ``include:`` of a record that passes
    everyone (RFC 7208 5.2, 5.6). Raises SPF-PASS-ALL like ``+all`` does."""
    lookup_errors: List[str] = field(default_factory=list)
    """The ``include``/``redirect`` targets whose lookup got no answer (SERVFAIL, a timeout), as
    ``domain: error``: a temperror (RFC 7208 5.2). What they say is not known, so the record is
    not evaluated -- neither effective nor passing everyone -- and DNS-LOOKUP-FAILED names them."""
    syntax_errors: List[str] = field(default_factory=list)
    """The terms that are syntax errors, of the record or (as ``domain: term``) of a record it
    includes or redirects to: an unknown mechanism, an ``include`` with no domain, a prefix
    length out of range, a second ``redirect=``... RFC 7208 4.6: any one makes check_host()
    return permerror, so receivers ignore the record (SPF-PERMERROR)."""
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
    inherited_from: str = ""
    """The organisational domain whose record applies when this domain publishes none
    (RFC 7489 6.6.3): ``policy`` is then that record's ``sp`` (or ``p``)."""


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
    authenticated: Optional[bool] = None
    """Whether the policy's HTTPS certificate validated for ``mta-sts.<domain>`` (RFC 8461 3.3):
    a sender discards a policy it cannot authenticate. ``None`` when it was not checked (no
    trust store, or no policy fetched)."""
    authentication_note: str = ""
    """Why ``authenticated`` is ``None`` for a fetched policy: ``no-store`` (no trust store,
    ``--no-trust``) or ``no-answer`` (the certificate, or an intermediate it needed, did not
    answer). Empty when it was checked, or in an older report."""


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
    dkim_error: Optional[str] = None
    """A selector lookup that failed (SERVFAIL, a timeout), as ``selector: error``: with no
    key found, "no DKIM key" was not established."""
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
    """The SASL mechanisms the service advertised (upper-cased) in cleartext, before STARTTLS."""
    tls_auth_mechanisms: Tuple[str, ...] = ()
    """The SASL mechanisms it advertised inside TLS (after STARTTLS, or on an implicit-TLS
    port): a server with ``smtpd_tls_auth_only`` or Dovecot's defaults shows them only there."""
    tls_auth_unread: Optional[str] = None
    """Why the SASL mechanisms inside TLS could **not** be read -- one of
    :data:`TLS_AUTH_UNREAD_REASONS` -- or ``None`` when they were read, or when there was
    nothing to read (no TLS on the service). Set, it says that an empty
    :attr:`tls_auth_mechanisms` means "not looked at", never "none offered": a weak mechanism
    announced only inside TLS (CRAM-MD5 behind ``smtpd_tls_auth_only``) was not detected, and
    every report says so instead of reading as clean."""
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
    """The chain the service is judged by. A service with a certificate per key family
    (RSA and ECDSA) serves each to the clients whose offer allows it, so every chain is
    fetched and the WORST is kept here; the others are in :attr:`other_certificates`."""
    tls12_signature_choice: Optional[str] = None
    """The TLS 1.2 signature scheme the service signs with when a client offers the usual list
    of a current client (ECDSA, then RSA-PSS, then PKCS#1 v1.5, SHA-1 last); ``None`` when not
    asked (no TLS 1.2 key exchange measured, or a report of an older version). Every TLS 1.2
    scheme is also asked for alone; what the server uses only when a client asks for nothing
    better does not score: SHA-1 is the finding ``signature-sha1-on-request``, PKCS#1 v1.5 with
    SHA-2 is listed and not scored."""
    tls12_sha1_preferred_over: Optional[str] = None
    """A SHA-2 scheme the TLS 1.2 service accepts and passes over for SHA-1 when a client offers
    both, SHA-2 first (a server that orders the schemes by its own preference, answering a
    client without RSA-PSS with SHA-1): then SHA-1 is its preference and is judged as offered,
    whatever :attr:`tls12_signature_choice` says. ``None`` when it never does, when there was
    nothing to ask (no SHA-1 accepted, or SHA-1 already the usual choice), or in a report of an
    older version."""
    active_probes: Optional[bool] = None
    """Whether the crafted active probes (and the revocation checks behind ``--active``) ran on
    this service: what only they measure is not assessed when they did not. ``None`` in a
    report of an older version (a reanalysis takes the report's own flag)."""
    probes_not_tested: Dict[str, str] = field(default_factory=dict)
    """The active probes that asked nothing of this service, by probe (``heartbleed``,
    ``ccs-injection``, ``robot``, ``renegotiation``, ``starttls-injection``) with why -- one
    of :data:`PROBE_NOT_TESTED_REASONS`: the server did not complete the probe's handshake
    (``handshake``), the measure was lost (``cut``), or the service accepts only a version
    the probe does not speak (``version``: SSL 3.0). Such a probe is never "not
    vulnerable": the active probes are then not measured (R5-01). Empty when every probe
    ran, or in an older report."""
    other_certificates: List[str] = field(default_factory=list)
    """The other chains the service serves to a client asking for another key family, each
    described by its leaf (subject, key type and size): judged, but better than the one in
    :attr:`certificate`."""
    other_certificate_chains: List[CertificateChain] = field(default_factory=list)
    """Those other chains themselves, in the order of :attr:`other_certificates`: what does not
    change the grade (a leaf about to expire) is still reported for each of them."""
    dane: Optional[DaneInfo] = None
    dane_downgrade: bool = False
    """A DNSSEC-authenticated TLSA record is published for this service, but it presented no
    usable TLS (STARTTLS stripped/refused, handshake failed, or unreachable) -- a DANE downgrade
    (RFC 7672 makes TLS mandatory once a TLSA record exists)."""
    tlsa_absent: bool = False
    """For a service that presented no usable TLS: the lookup established that NO
    DNSSEC-authenticated TLSA record is published for it, so no DANE protects it. ``False``
    when one is (``dane_downgrade``) or when that could not be established -- which a
    "for every MX" requirement then reports as not checked rather than as met or unmet."""
    caa: Optional[CaaInfo] = None
    """The CAA policy at the MX host: which CAs may issue its certificate (RFC 8659)."""
    features: Optional[TlsFeatures] = None
    """Handshake features: secure renegotiation, EMS, EtM, downgrade protection, cipher
    preference, resumption, GREASE tolerance, OCSP stapling and TLS compression."""
    sslv2_export_ciphers: bool = False
    """The SSL 2.0 SERVER-HELLO offered 40-bit export ciphers, making DROWN practical."""
    incomplete: bool = False
    """Some probe of this service failed for a network reason (a timeout, a reset, a server
    limiting connections) after its retries, so part of the offer was NOT measured. An
    incomplete scan can never be graded as good: the verdict is at best ``unknown`` and the
    grade is marked as incomplete (see :func:`assessment.assess`)."""
    unmeasured: List[str] = field(default_factory=list)
    """Which checks could not be measured when :attr:`incomplete` is set (``protocols``,
    ``ciphers``, ``groups``, ``signatures``, ``certificate``, ``features``, ...)."""
    unmeasured_causes: Dict[str, str] = field(default_factory=dict)
    """For an item of :attr:`unmeasured` that the network did not cause, why: ``unsupported``
    (a handshake this tool's client does not complete) or ``too-long`` (an answer past the size
    it may have). An item without a cause here was lost to the network."""
    grade: str = ""
    """The letter grade for the transport, A+ down to F."""
    verdict: Verdict = Verdict.UNKNOWN
    strength: Optional[SecurityStrength] = None
    score: Optional[ScoreBreakdown] = None
    classes: List[ClassAssessment] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    """Sorted worst-first by the scanner once assembled; the reports keep that order."""
    vulnerabilities: List[VulnerabilityMatch] = field(default_factory=list)
    compliance: List[ComplianceResult] = field(default_factory=list)
    """This service measured against each selected compliance profile (RFC-neutral: the
    crypto/TLS layer against Mozilla, BSI, PCI, NIST, ... -- see :mod:`compliance`)."""
    recommendations: List[Recommendation] = field(default_factory=list)
    """The ready-to-paste configuration block (Postfix for SMTP, Dovecot for IMAP/POP3) that
    closes the findings configuration can close -- see :func:`assessment.build_recommendations`."""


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
    dns_records: List[Recommendation] = field(default_factory=list)
    """The DNS records (SPF, DMARC, MTA-STS, TLS-RPT, TLSA...) that close the domain findings
    present -- the DNS-side counterpart of :attr:`EndpointResult.recommendations`."""
    error: Optional[str] = None
    mx_lookup_failed: bool = False
    """The MX lookup got no answer (SERVFAIL, REFUSED, a timeout): the exchangers are not known,
    none was scanned, and nothing that depends on them is judged."""
    verdict: Verdict = Verdict.UNKNOWN
    """The domain's aggregate verdict: the worst of its services' verdicts and of its own
    findings (a HIGH or CRITICAL domain finding makes it insecure) -- see
    :func:`assessment.target_verdict`."""


@dataclass
class ScanSummary:
    """The whole run in numbers, so a report can open with what matters most."""

    targets_scanned: int = 0
    services_scanned: int = 0
    reachable: int = 0
    unreachable: int = 0
    by_verdict: Dict[str, int] = field(default_factory=dict)
    by_grade: Dict[str, int] = field(default_factory=dict)
    by_severity: Dict[str, int] = field(default_factory=dict)
    """Findings and vulnerabilities across every service and domain, counted by severity."""
    by_finding: Dict[str, int] = field(default_factory=dict)
    """Finding id -> how many services/domains carry it, most widespread first."""
    by_vulnerability: Dict[str, int] = field(default_factory=dict)
    """Vulnerability id -> how many services matched it, most widespread first."""
    vulnerable: int = 0
    """Services with at least one matched vulnerability."""
    average_score: Optional[float] = None
    incomplete: int = 0
    """Services scanned only in part: their score is a ceiling, so they are not averaged."""
    """The mean final score of the graded services, or None when none was graded."""


@dataclass
class UnjudgedCheck:
    """One judgement a reanalysis could not make, and why.

    A stored report holds the observations a scan wrote down, not the network it ran
    against. Re-judging it therefore cannot remake every judgement: a check whose raw
    observation was never recorded -- because the probe did not run, or because the schema
    of the day had no field for it -- has no input to be re-judged from. Such a check is
    declared here, by name and scope, and never quietly reported as clean: a reanalysis
    that comes out better than reality by keeping silent about what it lacks is worse than
    no reanalysis at all.
    """

    check: str
    """The check's stable identifier, e.g. ``dane-authentication`` (English, like a
    finding id, so a tool can key on it)."""
    scope: str
    """Where the gap is: ``example.com`` for a domain, ``mx1.example.com:25`` for a
    service, empty for the run as a whole."""
    reason: str
    """Translated prose saying why the judgement could not be remade."""


@dataclass
class ReanalysedSource:
    """One stored report a reanalysis was built from."""

    path: str = ""
    scanned_at: str = ""
    """When the observations were taken, as the source recorded it; empty when the
    source predates the field, which the reports say rather than guess."""
    schema_version: int = 0
    """The report schema the source declared; ``0`` for one written before the schema
    carried a version."""


@dataclass
class ReanalysisProvenance:
    """Where a re-judged report came from, and what it could not re-judge.

    Its presence is what keeps a reanalysis from passing as a fresh scan: every human
    format opens with it, and the JSON carries it under ``reanalysed_from``.
    """

    sources: List[ReanalysedSource] = field(default_factory=list)
    reanalysed_at: str = ""
    """When the stored observations were re-judged -- today, and never to be confused
    with :attr:`ReanalysedSource.scanned_at`, which is when they were taken."""
    unjudged: List[UnjudgedCheck] = field(default_factory=list)


@dataclass
class MailScanReport:
    """Every target's result from one run."""

    results: List[MailTargetResult] = field(default_factory=list)
    summary: ScanSummary = field(default_factory=ScanSummary)
    """Filled by the scanner (:func:`scanner.summarise`) once every target is in."""
    profiles_evaluated: List[str] = field(default_factory=list)
    """The ids of the conformance profiles the run evaluated (``--profile``); empty when
    none was asked for, which the human reports say in one line instead of staying silent."""
    scanned_at: str = ""
    """When the observations in this report were taken, ISO-8601 UTC. A reanalysis keeps
    the **original** scan's stamp here: the report describes what the network looked like
    then, and dating it today would be a lie with a report's formatting."""
    reanalysed_from: Optional[ReanalysisProvenance] = None
    """Set only when the report was re-judged from stored reports instead of scanned."""
    command_line: str = ""
    """The command that produced the report, as typed (empty for one built in code)."""
    duration_ms: int = 0
    """How long the run took, from the command line to the finished report."""
    policy: Dict[str, str] = field(default_factory=dict)
    """The policy the report was judged by: its ``name``, ``version`` and ``source`` file."""
    active_probes: Optional[bool] = None
    """Whether the scan ran the active probes (``--active``): ``False`` says they were
    not run, so what only they detect is not assessed rather than clean; ``None`` for
    a report that does not say (a reanalysis, or one saved by an older version)."""
    trust_evaluated: Optional[bool] = None
    """Whether certificate chains were validated against a trust store: ``False`` with
    ``--no-trust``, so "the chain does not reach a trusted root" -- and its F cap -- was not
    checked; ``None`` for a report that does not say."""

    def conformance_evaluated(self) -> bool:
        """Whether any conformance profile was judged in this run: one was asked for, or a
        result carries a conformance outcome (a report built by hand or read from a file)."""
        return bool(self.profiles_evaluated) or any(
            result.compliance or any(endpoint.compliance for endpoint in result.endpoints)
            for result in self.results
        )
