"""Fetching a CRL and checking whether the certificate's serial is on it, trusting the
list only when it is authentic.

The OCSP fallback: where OCSP asks about one certificate, a CRL is the whole list of
serials a CA has revoked. This GETs the DER CRL the certificate's distribution point
names and looks for the leaf's serial -- but only after checking the CRL is signed by
the certificate's issuer, is that issuer's CRL, and is current. An unauthenticated,
wrong-issuer, or stale CRL yields an error, never a ``good`` an attacker could serve to
hide a revocation.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import FrozenSet, List, Optional, Sequence, Set, Tuple

from .. import webclient
from ..crypto import asn1
from ..crypto.asn1 import Asn1Error, Node
from ..models import REVOCATION_REASONS, CrlDistributionPoint
from ..tls.probe import DEFAULT_TIMEOUT
from .certificates import (
    CertificateError,
    _distribution_point_urls,
    _oid,
    _pss_parameters,
    _reason_flags,
    _signed_cert,
    _split_certificate,
    _time,
    parse_certificate,
    verify_signature,
)

_TIME_TAGS = (0x17, 0x18)  # UTCTime, GeneralizedTime
_SEQUENCE = 0x30
_INTEGER = 0x02
_RSA_PSS_OID = "1.2.840.113549.1.1.10"


def _tbs_offset(tbs: Node) -> int:
    """The index of the signature AlgorithmIdentifier in a TBSCertList (0, or 1 when the
    optional version INTEGER precedes it)."""
    return 1 if tbs.children[0].tag == _INTEGER else 0


class CrlError(ValueError):
    """A CRL this reader cannot use: malformed, or outside what it processes."""


#: All of RFC 5280's revocation reasons: a "good" needs CRLs that, together, cover them all.
ALL_REASONS: FrozenSet[str] = frozenset(REVOCATION_REASONS)

_OID_CRL_NUMBER = "2.5.29.20"
_OID_DELTA_CRL = "2.5.29.27"
_OID_ISSUING_POINT = "2.5.29.28"
_OID_AUTHORITY_KEY_ID = "2.5.29.35"
_OID_ISSUER_ALT_NAME = "2.5.29.18"
_OID_FRESHEST_CRL = "2.5.29.46"
_OID_AUTHORITY_INFO = "1.3.6.1.5.5.7.1.1"
#: The CRL extensions this reader processes or may ignore (RFC 5280 5.2); the delta CRL
#: indicator and the issuing distribution point are processed below.
_KNOWN_CRL_EXTENSIONS = frozenset({
    _OID_CRL_NUMBER, _OID_DELTA_CRL, _OID_ISSUING_POINT, _OID_AUTHORITY_KEY_ID,
    _OID_ISSUER_ALT_NAME, _OID_FRESHEST_CRL, _OID_AUTHORITY_INFO,
})
_OID_CERTIFICATE_ISSUER = "2.5.29.29"
#: The entry extensions it processes or may ignore (RFC 5280 5.3): reasonCode,
#: invalidityDate, and certificateIssuer -- which, on an indirect CRL, says whose certificates
#: this entry and the ones after it are.
_KNOWN_ENTRY_EXTENSIONS = frozenset({"2.5.29.21", "2.5.29.24", _OID_CERTIFICATE_ISSUER})
_DIRECTORY_NAME = 4  # GeneralName [4] directoryName


def _extensions(node: Node) -> List[Tuple[str, bool, bytes]]:
    """``(oid, critical, value)`` of each Extension of an Extensions SEQUENCE."""
    found = []
    for extension in node.children:
        parts = extension.children
        critical = len(parts) == 3 and parts[1].tag == 0x01 and parts[1].content != b"\x00"
        found.append((_oid(parts[0]), critical, parts[-1].content))
    return found


@dataclass
class CrlContents:
    """What a CRL says, once read: the revoked serials and its own extensions."""

    revoked: Set[int] = field(default_factory=set)
    extensions: List[Tuple[str, bool, bytes]] = field(default_factory=list)


def read_crl(der: bytes) -> CrlContents:
    """Read a DER CertificateList (RFC 5280 5.1): the serials it revokes of its own issuer's
    certificates, and its extensions. On an indirect CRL an entry's certificateIssuer names
    whose certificates it and the entries after it are (RFC 5280 5.3.3): those of another
    issuer are not counted. Raises :class:`CrlError` when it cannot be read, or an entry
    carries a critical extension this reader does not process: such a CRL is not used."""
    try:
        tbs = asn1.parse(der).children[0]
        own = tbs.children[_tbs_offset(tbs) + 1].raw  # the CRL's issuer Name
        position = _tbs_offset(tbs) + 3  # past signature, issuer and thisUpdate
        if position < len(tbs.children) and tbs.children[position].tag in _TIME_TAGS:
            position += 1  # past the optional nextUpdate
        contents = CrlContents()
        rest = tbs.children[position:]
        if rest and rest[0].tag == _SEQUENCE:
            issuer = own
            for entry in rest[0].children:
                if len(entry.children) > 2:
                    for oid, critical, value in _extensions(entry.children[2]):
                        if oid == _OID_CERTIFICATE_ISSUER:
                            issuer = _directory_name(value)
                        elif critical and oid not in _KNOWN_ENTRY_EXTENSIONS:
                            raise CrlError("a CRL entry carries a critical extension "
                                           "this tool cannot process")
                if issuer == own:
                    contents.revoked.add(entry.children[0].integer())
            rest = rest[1:]
        if rest and rest[0].tag_class == asn1.CLASS_CONTEXT and rest[0].tag_number == 0:
            contents.extensions = _extensions(rest[0].children[0])
        return contents
    except (Asn1Error, IndexError, ValueError) as exc:
        if isinstance(exc, CrlError):
            raise
        raise CrlError("the CRL could not be read") from exc


def _directory_name(general_names: bytes) -> bytes:
    """The Name of the first directoryName in a GeneralNames (``b""`` when there is none)."""
    for name in asn1.parse(general_names).children:
        if name.tag_class == asn1.CLASS_CONTEXT and name.tag_number == _DIRECTORY_NAME:
            return name.children[0].raw
    return b""


def _scope(
    contents: CrlContents, point_urls: Sequence[str], is_ca: bool,
) -> FrozenSet[str]:
    """The reasons this CRL covers for the certificate, by RFC 5280 6.3.3 (b) and (d): its
    critical extensions, a delta indicator and the issuing distribution point must let it
    be used, and the point must be the one asked. Raises :class:`CrlError` otherwise."""
    reasons = ALL_REASONS
    for oid, critical, value in contents.extensions:
        if oid not in _KNOWN_CRL_EXTENSIONS:
            if critical:  # RFC 5280 5.2: such a CRL MUST NOT be used
                raise CrlError("the CRL carries a critical extension this tool cannot process")
            continue
        if oid == _OID_DELTA_CRL:  # RFC 5280 5.2.4: a delta is not a complete list
            raise CrlError("a delta CRL is not a complete list")
        if oid == _OID_ISSUING_POINT:
            reasons = _issuing_point(asn1.parse(value), point_urls, is_ca)
    return reasons


def _issuing_point(idp: Node, point_urls: Sequence[str], is_ca: bool) -> FrozenSet[str]:
    """The reasons an IssuingDistributionPoint lets the CRL cover (RFC 5280 5.2.5)."""
    reasons = ALL_REASONS
    for part in idp.children:
        number = part.tag_number
        flag = number != 0 and number != 3 and part.content not in (b"", b"\x00")
        if number == 0:
            urls = _distribution_point_urls(part)
            if urls is None or not set(urls) & set(point_urls):
                raise CrlError("the CRL is for another distribution point")
        elif number == 3:
            reasons = frozenset(_reason_flags(part))
        elif flag and number == 1 and is_ca:
            raise CrlError("the CRL covers only end-entity certificates")
        elif flag and number == 2 and not is_ca:
            raise CrlError("the CRL covers only CA certificates")
        elif flag and number == 5:
            raise CrlError("the CRL covers only attribute certificates")
    return reasons


def _serial(leaf_der: bytes) -> Optional[int]:
    try:
        certificate, index = _split_certificate(leaf_der)
        return certificate.children[0].children[index].integer()
    except (Asn1Error, IndexError):
        return None


def _crl_is_authentic(der: bytes, issuer_der: bytes, now: float) -> bool:
    """Whether the CRL is signed by ``issuer_der``, names it as the issuer, and is
    current (RFC 5280 5): every precondition for trusting its revoked-serial list."""
    issuer = _signed_cert(issuer_der)
    if issuer is None:
        return False
    try:
        crl = asn1.parse(der)
        tbs = crl.children[0]
        start = _tbs_offset(tbs)
        # The cheap structural checks first, so a wrong-issuer or stale CRL is rejected
        # without an expensive signature verification; the signature still gates the True.
        if tbs.children[start + 1].raw != issuer.subject:  # the CRL's issuer Name
            return False
        if _time(tbs.children[start + 2]) > now:  # thisUpdate is in the future
            return False
        next_update = tbs.children[start + 3] if start + 3 < len(tbs.children) else None
        if next_update is not None and next_update.tag in _TIME_TAGS and _time(next_update) < now:
            return False  # the CRL has expired
        oid = _oid(crl.children[1].children[0])
        signature = crl.children[2].content[1:]  # BIT STRING, drop the unused-bits byte
        pss = _pss_parameters(crl.children[1]) if oid == _RSA_PSS_OID else None
        return verify_signature(tbs.raw, oid, signature, issuer, pss) is True
    except (Asn1Error, IndexError, ValueError):
        return False


@dataclass
class CrlAnswer:
    """What one CRL said of a certificate: ``revoked``, ``good`` for the ``covered`` reasons,
    or no status (``""``) with the ``error`` that kept it from saying."""

    status: str = ""
    error: Optional[str] = None
    covered: FrozenSet[str] = frozenset()


def ask_crl(
    cert_der: bytes, issuer_der: bytes, url: str, point: Optional[CrlDistributionPoint] = None,
    timeout: float = DEFAULT_TIMEOUT, now: Optional[float] = None,
) -> CrlAnswer:
    """Fetch the CRL at ``url`` -- one of ``point``'s -- and say whether the certificate's
    serial is on it. The list is used only when it is an authentic, current CRL from the
    certificate's issuer, complete (not a delta), with no critical extension this cannot
    process, and whose issuing distribution point is the one asked and admits this kind of
    certificate (RFC 5280 5.2, 6.3.3). A serial not on it is ``good`` for the reasons it
    covers -- the point's, narrowed by the CRL's onlySomeReasons; the caller must gather
    every reason before it can say "not revoked"."""
    point = point if point is not None else CrlDistributionPoint(urls=[url])
    serial = _serial(cert_der)
    if serial is None:
        return CrlAnswer(error="could not read the certificate serial")
    body, error = webclient.http_request(url, "GET", timeout)
    if error is not None:
        return CrlAnswer(error=error)
    assert body is not None  # a body comes back whenever there is no error
    if not _crl_is_authentic(body, issuer_der, now if now is not None else time.time()):
        return CrlAnswer(error="CRL is not an authentic, current list from the issuer")
    try:
        contents = read_crl(body)
        covered = _scope(contents, point.urls or [url], parse_certificate(cert_der).is_ca)
    except (CrlError, CertificateError, Asn1Error, IndexError) as exc:
        message = str(exc) if isinstance(exc, CrlError) else "the CRL could not be read"
        return CrlAnswer(error=message)
    if serial in contents.revoked:
        return CrlAnswer(status="revoked")
    covered &= frozenset(point.reasons) if point.reasons else ALL_REASONS
    return CrlAnswer(status="good", covered=covered)
