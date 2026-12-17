"""Orchestrating a mail-security scan: from a target to a filled-in result.

For a domain, the scanner resolves its MX hosts (RFC 5321) and probes each on the
requested ports; for a pinned host or address it probes that directly. On each
service it drives the STARTTLS dialogue (or connects implicitly), enumerates the
TLS versions and cipher suites the service offers, retrieves and parses the
certificate, and checks DANE/TLSA. It never sends mail and never authenticates:
it measures what a server presents.

The scoring, the compliance profiles and the DNS policy layer (SPF, DKIM, DMARC,
MTA-STS, TLS-RPT) build on this result in later phases; this module produces the
raw observation.
"""

from __future__ import annotations

import functools
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Callable, Dict, FrozenSet, List, Optional, Sequence, Set, Tuple, TypeVar

from . import (
    assessment,
    bimi,
    budget,
    compliance,
    dkim,
    dmarc,
    dns,
    domain_findings,
    egress,
    mtasts,
    policy_findings,
    spf,
    tlsrpt,
    transport,
    webclient,
)
from .i18n import Translator
from .messages import MESSAGES
from .models import (
    INTERNAL_ERROR,
    CertificateChain,
    CertificateInfo,
    CrlDistributionPoint,
    DaneInfo,
    DomainPolicies,
    EndpointResult,
    Finding,
    KeyExchangeGroup,
    MailScanReport,
    MailTarget,
    MailTargetResult,
    MxRecord,
    ProtocolSupport,
    RevocationStatus,
    ScanSummary,
    Severity,
    SkippedUrls,
    TrustStatus,
    Verdict,
    VulnerabilityMatch,
    is_ip_literal,
    now_iso,
    severity_rank,
)
from .names import hostname_problem
from .pki.certificates import (
    MAX_URLS_PER_KIND,
    TrustStore,
    build_certificate_chain,
    complete_chain_via_aia,
    http_urls,
    issuer_der,
    load_trust_store,
)
from .pki.crl import ALL_REASONS, ask_crl
from .pki.ocsp import authenticated_status, check_ocsp
from .plugins import FleetView, Plugin, ScannedServer, ServerView
from .plugins.runner import run_fleet, run_plugins
from .policy import Policy
from .relay import check_open_relay, check_user_enumeration
from .remediation import finding_text, make_finding, restate_items
from .starttls import DEFAULT_TIMEOUT
from .starttls_injection import check_starttls_injection
from .targets import service_for_port
from .tls import accepted, tls13
from .tls.active import check_ccs_injection, check_heartbleed
from .tls.constants import PROTOCOL_VERSIONS, ProtocolVersionSpec
from .tls.probe import CLIENT_CERTIFICATE_REQUIRED, Connect
from .tls.robot import check_robot, static_rsa_suites
from .tls.tls12 import (
    DEFAULT_OFFER,
    DHE_NOT_A_GROUP,
    SHA1_SCHEMES,
    Offer,
    measured_offer,
    offer_measured,
    probe_client_renegotiation,
    probe_dh_parameters,
)
from .tls.tls12 import offering as tls12_offering
from .vulnerabilities import ACTIVE_PROBE_VULNERABILITIES, active_text

#: The most MX hosts, and RFC 6186 SRV services, one domain gets scanned. The zone owner
#: chooses how many it lists: seventy MX or a few thousand SRV records turned one target into a
#: port scan of the owner's choosing. Real domains list a handful (Postfix tries 5 addresses);
#: what is left out is the target's error, so the scan reads as incomplete, never complete.
MAX_MX_HOSTS = 10
MAX_SRV_SERVICES = 16


T = TypeVar("T")

_MX_LOOKUP_FAILED = "the MX lookup failed"


def _resolve_hosts(
    target: MailTarget, timeout: float
) -> Tuple[List[str], List[MxRecord], Optional[str]]:
    """The hosts to probe for ``target``, the MX records found, and any lookup error.

    A pinned target is its own single host. A domain is resolved by MX; a domain
    with no MX is its own implicit exchanger (RFC 5321 5.1), and a null MX
    (RFC 7505) means it accepts no mail, so there is nothing to probe.
    """
    if not target.discover_mx:
        return [target.host], [], None
    records, error = dns.query_mx(target.host, timeout)
    if error is not None:
        # The lookup got no answer (SERVFAIL, REFUSED, a timeout): the exchangers are not known.
        # RFC 5321 5.1 takes the domain as its own exchanger only when the answer says it has
        # no MX; scanning the name here would grade a host that may not be its mail server at
        # all. Nothing is scanned, and the target says why (exit 3).
        return [], [], f"{_MX_LOOKUP_FAILED}, so no exchanger was scanned: {error}"
    if domain_findings.is_null_mx(records):
        return [], records, None  # null MX: the domain accepts no mail
    # De-duplicate exchangers case-insensitively: a domain may list the same host under several
    # MX records (or differing case), and scanning it twice yields duplicate endpoints -- wasted
    # work, and identical (host,port) series that make the OpenMetrics exposition invalid.
    hosts: List[str] = []
    seen: Set[str] = set()
    invalid: List[str] = []
    for record in records:
        if not record.exchange:
            continue  # the root: a null MX only alone and at preference 0 (RFC 7505 3)
        problem = hostname_problem(record.exchange)
        if problem is not None:
            # The name comes from the zone owner and may be anything a label can hold; it is
            # never handed to getaddrinfo (whose IDNA codec raised past every caller), it is
            # the target's error -- and the other exchangers are still scanned.
            invalid.append(f"{record.exchange!r} ({problem})")
        elif record.exchange.lower() not in seen:
            seen.add(record.exchange.lower())
            hosts.append(record.exchange)
    problems: List[str] = []
    if invalid:
        problems.append("an MX record names an invalid host: " + ", ".join(invalid))
    if len(hosts) > MAX_MX_HOSTS:
        problems.append(f"only the first {MAX_MX_HOSTS} of {len(hosts)} MX hosts were scanned "
                        f"(not scanned: {', '.join(hosts[MAX_MX_HOSTS:])})")
        hosts = hosts[:MAX_MX_HOSTS]
    if problems:
        return hosts, records, "; ".join(problems)
    if not hosts and records:
        # only "MX <n> ." with n != 0: not a null MX, and no exchanger to deliver to either
        return [], records, "an MX record names the root without being a null MX (RFC 7505)"
    if not hosts:
        hosts = [target.host]  # no MX at all: the domain is its own exchanger (RFC 5321 5.1)
    return hosts, records, None


def _pkix_valid(trust: TrustStatus) -> Optional[bool]:
    """Whether ordinary PKIX validation passed, for the DANE PKIX-* usages (RFC 6698):
    True when the chain reached a trusted root, False on a definite failure, None when
    trust was not evaluated (no store, or --no-trust)."""
    if trust is TrustStatus.TRUSTED:
        return True
    if trust in (TrustStatus.NOT_CHECKED, TrustStatus.UNKNOWN):
        return None
    return False


#: Why a certificate's status was not asked of anything: a fact of the certificate, said.
_NO_HTTP_URL = "the certificate names no http:// URL"


def _ocsp_answer(der: bytes, issuer: bytes, urls: List[str], timeout: float,
                 ) -> Tuple[str, Optional[str]]:
    """The first ``good`` or ``revoked`` of the OCSP responders, asked in turn (they are
    alternatives, RFC 5280 4.2.2.1). An answer with no status -- an error status such as
    ``tryLater`` (RFC 6960 2.3), one not authentic or stale, ``unknown``, an HTTP error --
    is not one: the next URL is asked, and with none left the status stays unknown, with
    the last reason."""
    fetchable = http_urls(urls)[:MAX_URLS_PER_KIND]
    status, error = "", _NO_HTTP_URL if not fetchable else None
    for url in fetchable:
        status, error = check_ocsp(der, issuer, url, timeout)
        if status in ("good", "revoked"):
            return status, None
        if status == "unknown" and error is None:
            error = "the OCSP responder does not know the certificate"
    return status, error


def _crl_answer(cert: CertificateInfo, der: bytes, issuer: bytes, timeout: float,
                ) -> Tuple[str, Optional[str]]:
    """What the certificate's CRLs say (RFC 5280 6.3.3): ``revoked`` as soon as a usable CRL
    lists it; ``good`` only once the usable CRLs of its distribution points cover every
    revocation reason; else no status, with why. Each point's URLs are alternatives, tried
    in turn until one gives a usable CRL; a CRL outside the point's scope is not one."""
    # A report of an older version carries only the flat URL list: one point, all reasons.
    points = cert.crl_points or [CrlDistributionPoint(urls=list(cert.crl_urls))]
    covered: FrozenSet[str] = frozenset()
    error: Optional[str] = None
    budget_left = MAX_URLS_PER_KIND  # across every point: the certificate chooses them
    fetchable = False
    for point in points:
        if point.crl_issuer:
            error = "an indirect CRL (cRLIssuer) is not followed"
            continue
        for url in http_urls(point.urls):
            if not budget_left:
                break
            budget_left -= 1
            fetchable = True
            answer = ask_crl(der, issuer, url, point, timeout)
            if answer.status == "revoked":
                return "revoked", None
            if answer.status == "good":
                covered |= answer.covered
                break
            error = answer.error
    if covered == ALL_REASONS:
        return "good", None
    if covered:
        error = error or "the CRLs reached do not cover every revocation reason"
    return "", error or (None if fetchable else _NO_HTTP_URL)


def _revocation_of(
    cert: CertificateInfo, ders: List[bytes], index: int,
    trust_store: Optional[TrustStore], timeout: float,
) -> Optional[RevocationStatus]:
    """Ask the OCSP responders and CRLs ``cert`` (``ders[index]``) names whether it is
    revoked, of its issuer -- which names it in the request and authenticates the answer
    (see ``pki/ocsp.py``/``pki/crl.py``). ``None`` when it names neither; unchecked, with
    the reason, when the issuer is not at hand to ask. Not known -- neither ``good`` nor
    ``revoked`` from any source -- leaves "revocation" not measured, unless only ``ldap://``
    URLs were named (a fact of the certificate) or trust was not evaluated (no store)."""
    # A report of an older version carries only the first OCSP URL.
    ocsp_urls = cert.ocsp_urls or ([cert.ocsp_url] if cert.ocsp_url else [])
    if not (ocsp_urls or cert.crl_urls):
        return None
    der, issuer = ders[index], issuer_der(ders, index, trust_store)
    if issuer is None:
        if trust_store:
            budget.note_failure()
        return RevocationStatus(
            error="the issuer certificate is not at hand (not sent, nor in the trust store)")
    revocation = RevocationStatus(checked=True)
    errors: List[str] = []
    if ocsp_urls:
        revocation.ocsp, ocsp_error = _ocsp_answer(der, issuer, ocsp_urls, timeout)
        errors += [ocsp_error] if ocsp_error else []
    if cert.crl_urls:
        revocation.crl, crl_error = _crl_answer(cert, der, issuer, timeout)
        errors += [crl_error] if crl_error else []
    if not revocation.known():
        revocation.error = "; ".join(errors) or None
        if http_urls(ocsp_urls + cert.crl_urls):
            budget.note_failure()
    return revocation


def _check_revocation(
    chain: CertificateChain, ders: List[bytes], timeout: float,
    trust_store: Optional[TrustStore] = None,
) -> None:
    """Ask whether each certificate of the presented chain is revoked (an active check): the
    leaf, and every intermediate -- a revoked intermediate revokes all it issued (RFC 5280
    6.3), so the server's certificate is no longer valid either.

    Each is asked of its issuer: the next presented certificate, or the trust store's root
    when the server does not send it. A self-signed certificate -- a root -- is not asked
    about (nobody above it). One whose status could not be known says why, and leaves
    "revocation" not measured (see :func:`_revocation_of`)."""
    if chain.leaf is None:
        return
    with budget.phase("revocation"):
        for index, cert in enumerate(chain.certificates):
            if cert.is_self_signed:
                continue  # a trust anchor: nobody above it to ask
            status = _revocation_of(cert, ders, index, trust_store, timeout)
            if status is None:
                continue
            _note_skipped(chain, cert, "OCSP", cert.ocsp_urls)
            _note_skipped(chain, cert, "CRL", cert.crl_urls)
            if index == 0:
                chain.revocation = status
            else:
                status.subject = cert.subject
                chain.intermediate_revocations.append(status)


def _build_and_complete_chain(
    host: str, ders: List[bytes], trust_store: Optional[TrustStore], timeout: float
) -> Tuple[CertificateChain, List[bytes]]:
    """Build the chain and, if it does not reach a trusted root, try to complete it via AIA.

    The presented chain may only be missing an intermediate the server should have sent;
    fetch it from the AIA caIssuers URL (as a client would) and rebuild. Completion never
    confers trust on its own -- a fetched intermediate only helps reach a root already in
    the store.
    """
    chain = build_certificate_chain(host, ders, trust_store)
    if trust_store is not None and chain.trust is TrustStatus.UNTRUSTED:
        # An intermediate that could not be fetched -- the network, or a URL the tool refuses
        # (a control character, a bad host or port) -- leaves "aia" not measured: the chain is
        # then judged as served, and the report says completion was not possible (R3-C-02).
        tried: List[bool] = []

        def fetch(url: str) -> Optional[bytes]:
            body, error = webclient.http_request(url, "GET", timeout)
            tried.append(webclient.is_fetch_failure(error))
            return body

        extended, fetched = complete_chain_via_aia(ders, fetch)
        if not fetched and tried and all(tried):
            # Every caIssuers URL failed to fetch: "aia" not measured. One that answered with
            # something else is an answer; an ldap:// one only is not tried at all.
            chain.aia_unanswered = True
            with budget.phase("aia"):
                budget.note_failure()
        if fetched:
            ders = extended
            chain = build_certificate_chain(host, ders, trust_store)
            chain.aia_completed = True
        top = chain.certificates[-1] if chain.certificates and not fetched else None
        _note_skipped(chain, top, "caIssuers", top.ca_issuers_urls if top else [])
    return chain, ders


def _note_skipped(chain: CertificateChain, cert: Optional[CertificateInfo], kind: str,
                  urls: List[str]) -> None:
    """Say, in the chain, that ``cert`` names more ``http://`` URLs of ``kind`` than are
    fetched (:data:`MAX_URLS_PER_KIND`): the rest were skipped, not asked."""
    named = len(http_urls(urls))
    if cert is not None and named > MAX_URLS_PER_KIND:
        chain.skipped_urls.append(SkippedUrls(kind=kind, subject=cert.subject, named=named,
                                              tried=MAX_URLS_PER_KIND))


def _run_active_probes(
    result: EndpointResult, host: str, port: int, sni: str,
    connect: Optional[Connect], timeout: float, t: Optional[Translator] = None,
) -> None:
    """Send the crafted, potentially disruptive probes and fold any confirmed *live*
    vulnerability into the endpoint. Only reached behind ``--active``. ``connect`` is the
    STARTTLS connector for a STARTTLS service, or ``None`` for an implicit-TLS port; ``t``
    translates the remediation of the finding the DH probe can raise.

    The probe modules are low level and translator-free by design: what they write as
    evidence is English, and the catalogue holds the same sentence in every language
    (``fnd.<id>.evidence``), so it is said in the report's language here -- and again on a
    reanalysis, which matches the recorded sentence against the same entries.
    """
    def vulnerability(
        vuln_id: str, evidence: List[str], bits: Optional[int] = None,
    ) -> VulnerabilityMatch:
        severity, references = ACTIVE_PROBE_VULNERABILITIES[vuln_id]
        return VulnerabilityMatch(
            id=vuln_id, name=active_text(t, vuln_id, "title", bits), severity=severity,
            description=active_text(t, vuln_id, "description", bits),
            remediation=active_text(t, vuln_id, "remediation", bits),
            references=list(references), evidence=restate_items(t, vuln_id, evidence))

    def confirmed(call: Callable[[], T]) -> Tuple[T, bool]:
        """Run one probe; whether what it returned stands: not when its measure was lost (a
        cut, the time limit, a cancellation) -- then the phase is already recorded as not
        measured, and a "vulnerable" it returned is not the server's answer (R3-B-02)."""
        before = budget.mark()
        value = call()
        return value, not budget.lost_since(before)

    def not_tested(probe: str, kept: bool, reason: str, detail: str = "") -> None:
        """A probe that asked nothing is said, with why, and leaves the active probes not
        measured -- never "not vulnerable" (R5-01) -- with its cause: a client certificate
        required, or a handshake or version this client does not take; never the network's,
        which a lost one has already recorded as such (R12-03)."""
        if detail == CLIENT_CERTIFICATE_REQUIRED:
            reason = "client-certificate"
        result.probes_not_tested[probe] = reason if kept else "cut"
        if kept:
            budget.note_failure(budget.CLIENT_CERTIFICATE if reason == "client-certificate"
                                else budget.UNSUPPORTED)

    # Heartbleed, CCS injection and renegotiation are TLS 1.0-1.2 matters: they apply when the
    # service accepted one of those versions, and offer what it accepted (R5-01).
    offer = _probe_offer(result)
    accepted = {protocol.id for protocol in result.protocols if protocol.supported}
    if offer is None and "ssl3" in accepted:
        # SSL 3.0 is the service's only version before TLS 1.3 (or at all): Heartbleed, CCS
        # injection, ROBOT and renegotiation apply to it, and these probes do not speak it.
        # Said, never "not vulnerable" (the grade is already capped for SSL 3.0).
        for probe in ("heartbleed", "ccs-injection", "robot", "renegotiation"):
            not_tested(probe, True, "version")
    if offer is not None:
        heartbleed, kept = confirmed(lambda: check_heartbleed(
            host, port, sni, timeout, connect=connect, offer=offer))
        if not (kept and heartbleed.tested):
            not_tested("heartbleed", kept, "handshake")
        elif heartbleed.vulnerable:
            result.vulnerabilities.append(vulnerability("HEARTBLEED", [heartbleed.detail]))
        ccs, kept = confirmed(lambda: check_ccs_injection(
            host, port, sni, timeout, connect=connect, offer=offer))
        if not (kept and ccs.tested):
            not_tested("ccs-injection", kept, "handshake")
        elif ccs.vulnerable:
            result.vulnerabilities.append(vulnerability("CCS-INJECTION", [ccs.detail]))
    # ROBOT in each TLS 1.0-1.2 version the service accepted a static-RSA suite in, with those
    # suites (R6-01): an oracle on AES-CBC-SHA256 or 3DES, or on TLS 1.0 only, is found too. A
    # probe that asked nothing is said, never "not vulnerable".
    for spec, rsa_suites in _robot_offers(result):
        robot, kept = confirmed(functools.partial(
            check_robot, host, port, sni, timeout, connect=connect, version=spec,
            suites=rsa_suites))
        if not (kept and robot.tested):
            not_tested("robot", kept, "handshake", robot.detail)
        elif robot.vulnerable:
            result.vulnerabilities.append(vulnerability("ROBOT", [robot.detail]))
            break
    if offer is not None:
        reneg, kept = confirmed(lambda: probe_client_renegotiation(
            host, port, sni, timeout, connect=connect, offer=offer))
        if not (kept and reneg.tested):
            not_tested("renegotiation", kept, "handshake", reneg.detail)
        elif reneg.accepted and not reneg.secure:
            result.vulnerabilities.append(vulnerability("INSECURE-RENEGOTIATION",
                                                        [reneg.detail]))
        elif reneg.accepted:
            result.vulnerabilities.append(vulnerability("CLIENT-RENEGOTIATION", [reneg.detail]))
    dh_bits, kept = confirmed(lambda: probe_dh_parameters(host, port, sni, timeout,
                                                          connect=connect))
    if not kept:
        dh_bits = None
    if dh_bits is not None and DHE_NOT_A_GROUP < dh_bits <= 1024:
        result.vulnerabilities.append(vulnerability(
            "LOGJAM", [finding_text(t, "LOGJAM", "evidence", bits=dh_bits)], bits=dh_bits))
    elif dh_bits is not None and DHE_NOT_A_GROUP < dh_bits < 2048:
        # (no group at all is no size: the group itself is graded insecure -- R13-02)
        result.findings.append(make_finding(
            t, "WEAK-DH", Severity.MEDIUM, bits=dh_bits,
            items=[finding_text(t, "LOGJAM", "evidence", bits=dh_bits)]))

    # A STARTTLS service (implicit TLS has no STARTTLS to inject into) -- but not
    # ManageSieve: RFC 5804 2.2 makes the server re-send its capabilities as soon as TLS is
    # up, which the probe would read as the answer to an injected command.
    if connect is not None and result.protocol != "managesieve":
        injection, kept = confirmed(lambda: check_starttls_injection(
            host, port, result.protocol, timeout=timeout, offer=offer or DEFAULT_OFFER))
        if not (kept and injection.tested):
            not_tested("starttls-injection", kept, "handshake", injection.detail or "")
        elif injection.vulnerable:
            result.vulnerabilities.append(vulnerability(
                "STARTTLS-INJECTION", [injection.detail or ""]))

    if result.protocol == "smtp":
        relay, kept = confirmed(lambda: check_open_relay(host, port, timeout=timeout))
        if kept and relay.is_open:
            result.vulnerabilities.append(vulnerability("OPEN-RELAY", [relay.detail]))
        enumeration, kept = confirmed(lambda: check_user_enumeration(host, port, timeout=timeout))
        if kept and enumeration.vrfy_open:
            result.vulnerabilities.append(vulnerability(
                "SMTP-VRFY-ENABLED", [enumeration.detail]))
        if kept and enumeration.expn_open:
            result.vulnerabilities.append(vulnerability(
                "SMTP-EXPN-ENABLED", [enumeration.detail]))


def _probe_offer(result: EndpointResult) -> Optional[Offer]:
    """What the TLS 1.0-1.2 active probes offer: the best of those versions the service
    accepted, the suites and groups it accepted (:func:`tls12.measured_offer`); ``None``
    when it accepted none of TLS 1.0-1.2. With no version measured at all (the enumeration
    lost), everything the client completes, asked for as TLS 1.2."""
    if not any(protocol.supported for protocol in result.protocols):
        return DEFAULT_OFFER
    versions = [protocol.id for protocol in result.protocols if protocol.supported]
    # the scan records each code (a suite read back without one is left out)
    suites = [int(suite.id, 16) for suite in result.cipher_suites if suite.id]
    groups = [group.id for group in result.groups if group.id is not None]
    return measured_offer(versions, suites, groups)


#: The versions ROBOT runs in: the RSA key transport of TLS 1.0-1.2.
_ROBOT_VERSIONS = [spec for spec in PROTOCOL_VERSIONS if spec.id in ("tls1_2", "tls1_1", "tls1_0")]


def _robot_offers(result: EndpointResult) -> List[Tuple[ProtocolVersionSpec, List[int]]]:
    """Each TLS 1.0-1.2 version the service accepted a static-RSA suite (``TLS_RSA_WITH_*``)
    in, with those suites. With no version measured at all (the enumeration lost), TLS 1.2 with
    every static-RSA suite: the probe then finds out for itself."""
    if not any(protocol.supported for protocol in result.protocols):
        return [(_ROBOT_VERSIONS[0], static_rsa_suites())]
    offers = []
    for spec in _ROBOT_VERSIONS:
        suites = [int(suite.id, 16) for suite in result.cipher_suites
                  if spec.id in suite.protocols and suite.name.startswith("TLS_RSA_WITH_")]
        if suites:
            offers.append((spec, suites))
    return offers


#: NIST SP 800-57 Part 1 Rev. 5 table 2: the security strength of a finite-field group.
_FFC_STRENGTH = ((15360, 256), (7680, 192), (3072, 128), (2048, 112), (1024, 80))


def dhe_group(bits: int) -> KeyExchangeGroup:
    """The DHE prime a server uses, as a key-exchange group named by its size (``DHE-1024``);
    the policy grades it by that size (:func:`assessment.dhe_classification`)."""
    strength = next((value for floor, value in _FFC_STRENGTH if bits >= floor), 0)
    return KeyExchangeGroup(name=f"DHE-{bits}", bits=strength, protocols=["tls1_2"])


def _merge_groups(
    first: Sequence[KeyExchangeGroup], second: Sequence[KeyExchangeGroup],
) -> List[KeyExchangeGroup]:
    """The groups of both enumerations, once each: a group both offer lists both protocols."""
    merged: List[KeyExchangeGroup] = []
    for group in list(first) + list(second):
        same = next((known for known in merged if known.name == group.name), None)
        if same is None:
            merged.append(KeyExchangeGroup(name=group.name, id=group.id, bits=group.bits,
                                           protocols=list(group.protocols)))
        else:
            same.protocols += [name for name in group.protocols if name not in same.protocols]
    return merged


def _only_ml_kem(result: EndpointResult) -> bool:
    """Whether the service's only key-exchange group is ML-KEM-1024 (CNSA 2.0): it refuses an
    X25519 share, so the probes that complete a handshake ask over ML-KEM-1024 instead."""
    return bool(result.groups) and all(group.name == "MLKEM1024" for group in result.groups)


#: ML-KEM-1024 (draft-ietf-tls-mlkem), the one group of a CNSA 2.0 server.
_MLKEM1024 = 0x0202
#: The groups every TLS 1.3 probe offers a share for (X25519, P-256, P-384).
_DEFAULT_TLS13_GROUPS = frozenset({0x001D, 0x0017, 0x0018})


def _tls13_group(result: EndpointResult) -> Optional[int]:
    """A group the service was measured to take in TLS 1.3 and the probes that complete a
    handshake offer alone -- when it takes none of the default ones: P-521, X448, a Brainpool
    curve of RFC 8734 or an RFC 7919 group -- or ML-KEM-1024, for a server with no other
    group (CNSA 2.0). ``None`` when a default group serves (R7-03, R8-01)."""
    if _only_ml_kem(result):
        return _MLKEM1024
    measured = [group.id for group in result.groups
                if group.id is not None and "tls1_3" in group.protocols]
    if any(code in _DEFAULT_TLS13_GROUPS for code in measured):
        return None
    return next((code for code in measured if code in tls13.EXTRA_GROUPS), None)


def _record_tlsa_pin(result: EndpointResult, host: str, port: int, timeout: float) -> None:
    """For a service that presented no usable TLS: whether a DNSSEC-authenticated TLSA record
    is published (a DANE downgrade) or established not to be (no DANE protects it)."""
    pin = dns.tlsa_pin(host, port, timeout)
    result.dane_downgrade = pin is True
    result.tlsa_absent = pin is False


def scan_endpoint(
    host: str, port: int, timeout: float = DEFAULT_TIMEOUT, active: bool = False,
    sni: Optional[str] = None, trust_store: Optional[TrustStore] = None,
    t: Optional[Translator] = None,
) -> EndpointResult:
    """:func:`_scan_endpoint`, in a scope of its own for the group the TLS 1.3 probes offer
    alone (:func:`tls13.offer_alone`): set once the service's groups are measured, it is the
    one base of every probe that completes a 1.3 handshake (R8-01)."""
    with tls13.offering(), tls12_offering(), accepted.scope():
        return _scan_endpoint(host, port, timeout, active, sni, trust_store, t)


def _scan_endpoint(
    host: str, port: int, timeout: float = DEFAULT_TIMEOUT, active: bool = False,
    sni: Optional[str] = None, trust_store: Optional[TrustStore] = None,
    t: Optional[Translator] = None,
) -> EndpointResult:
    """Probe one mail service: STARTTLS status, TLS offer, certificate and DANE.

    ``active`` adds the crafted, potentially disruptive probes (Heartbleed, CCS,
    ROBOT, renegotiation, Logjam) -- off by default; only for a service you may test.
    ``sni`` overrides the name sent in the TLS SNI extension -- for auditing a
    specific address (given as an IP, which carries no SNI) with the name the server
    expects; by default it is the host, or empty for a bare IP. ``trust_store`` is the
    CA bundle the presented chain is validated against; ``None`` skips trust evaluation.
    ``t`` is the run's translator, for the remediation text of the findings raised here.
    """
    protocol, implicit_tls = service_for_port(port)
    result = EndpointResult(host=host, port=port, protocol=protocol, implicit_tls=implicit_tls,
                            active_probes=active)
    if sni is None:
        sni = "" if is_ip_literal(host) else host

    if not implicit_tls:
        with budget.phase("starttls"):
            negotiation = transport.negotiate(protocol, host, port, timeout)
        if negotiation.starttls_accepted:
            budget.mark_answered()
        result.banner = negotiation.banner
        result.capabilities = negotiation.capabilities
        result.auth_mechanisms = negotiation.auth_mechanisms
        result.starttls_advertised = negotiation.starttls_advertised
        result.starttls_accepted = negotiation.starttls_accepted
        if negotiation.sock is not None:
            negotiation.sock.close()  # the enumeration re-opens its own connections
        # Reachable means a plaintext dialogue completed (a 220/greeting was read), not that the
        # banner text was non-empty: a server that greets with a bodyless "220" and offers no
        # STARTTLS still carries mail in the clear and must grade F/INSECURE, not ERROR. A refused
        # STARTTLS sets an error but still advertised it, so it is reachable too.
        result.reachable = negotiation.error is None or negotiation.starttls_advertised
        if not negotiation.starttls_accepted:
            result.error = negotiation.error
            # cleartext-only or unreachable: no TLS to measure, but a published TLSA pin means
            # this should have offered TLS -- record the DANE downgrade before giving up.
            _record_tlsa_pin(result, host, port, timeout)
            return result

    with budget.phase("protocols", "ciphers"):
        enumeration = transport.enumerate_service(
            host, port, protocol, implicit_tls, sni=sni, timeout=timeout
        )
    result.protocols = enumeration.protocols
    result.cipher_suites = enumeration.cipher_suites
    # From here on every probe's TLS 1.0-1.2 offer starts from what was accepted (R11).
    accepted.record([int(suite.id, 16) for suite in result.cipher_suites
                     if suite.id and any(version != "tls1_3" for version in suite.protocols)])
    result.reachable = result.reachable or enumeration.reachable
    if enumeration.error is not None and result.error is None:
        result.error = enumeration.error

    # SSL 2.0 uses its own framing, so it is probed separately and folded in as a version (its
    # own grade cap and the DROWN vulnerability then apply through the normal path). An
    # SSL-2.0-ONLY server answers nothing on the TLS enumeration, so the probe runs BEFORE the
    # reachability gate and counts as reachable -- otherwise a DROWN-exposed server would be
    # reported as merely unreachable instead of a critical finding and an F.
    with budget.phase("protocols"):
        sslv2 = transport.detect_sslv2(host, port, protocol, implicit_tls, timeout)
    if sslv2.supported:
        result.protocols.append(ProtocolSupport(name="SSL 2.0", id="ssl2", supported=True))
        result.sslv2_export_ciphers = sslv2.export_ciphers
        result.reachable = True

    if not result.reachable:
        _record_tlsa_pin(result, host, port, timeout)
        return result  # nothing answered on TLS or SSL 2.0: no certificate to fetch
    if not implicit_tls and not enumeration.reachable and not sslv2.supported:
        limit = budget.current()
        if limit is None or not limit.unmeasured:
            # The server said yes to STARTTLS and then no handshake completed: not a gap of the
            # network (that would be recorded as not measured) but a broken upgrade. A sender
            # at the usual opportunistic level falls back to cleartext on it, so it is judged
            # as STARTTLS that does not work -- never as "unknown" with nothing to say.
            result.starttls_accepted = False
            result.error = result.error or "STARTTLS was accepted but no TLS handshake completed"
        _record_tlsa_pin(result, host, port, timeout)
        return result

    supports_tls13 = any(protocol_support.id == "tls1_3" and protocol_support.supported
                         for protocol_support in result.protocols)
    if supports_tls13:
        with budget.phase("groups"):
            groups, post_quantum, _groups_error = transport.enumerate_groups_service(
                host, port, protocol, implicit_tls, sni=sni, timeout=timeout
            )
        result.groups = list(groups)  # a list of its own: a DHE prime may be added below
        result.post_quantum = post_quantum
        # A server that takes none of the default groups is offered its own, alone, by every
        # 1.3 probe from here on: certificate, signatures, OCSP staple, 0-RTT, client
        # certificate, the protocol inside TLS (R7-03, R8-01).
        tls13.offer_alone(_tls13_group(result))
        with budget.phase("signatures"):
            sig_mark = budget.mark()
            # A server whose only group is ML-KEM-1024 refuses an X25519 share: its schemes
            # (and its 0-RTT, below) are asked over the tool's own ML-KEM-1024 instead.
            result.signature_algorithms, sig_error = transport.enumerate_signatures_service(
                host, port, protocol, implicit_tls, sni=sni, timeout=timeout,
                post_quantum=_only_ml_kem(result), group=_tls13_group(result),
            )
            if sig_error is not None:
                # No scheme confirmed, or no answer: the class is not measured, said (R6-02) --
                # with why: a network failure, or a handshake this client did not complete
                # (R7-03), which a longer --timeout would not change.
                budget.note_failure(budget.NETWORK if budget.lost_since(sig_mark)
                                    else budget.UNSUPPORTED)
    if any(support.id == "tls1_2" and support.supported for support in result.protocols):
        # A TLS 1.2 service tells its curves and signature schemes in the ServerKeyExchange,
        # and they are not the TLS 1.3 ones: TLS 1.3 never signs with PKCS#1 v1.5 or SHA-1
        # (RFC 8446 4.2.3) and drops the curves before P-256, so a server that also speaks
        # 1.3 still signs with SHA-1 for a 1.2 client. Asked whenever 1.2 is offered, and
        # merged with what 1.3 said (A-14, N-02).
        with budget.phase("groups", "signatures"):
            groups12, schemes12 = transport.enumerate_tls12_key_exchange_service(
                host, port, protocol, implicit_tls, sni=sni, timeout=timeout)
        result.groups = _merge_groups(result.groups, groups12)
        result.signature_algorithms = list(result.signature_algorithms) + [
            scheme for scheme in schemes12 if scheme not in result.signature_algorithms]
        curves12 = [group.id for group in groups12 if group.id is not None]
        if schemes12:
            # Each scheme was asked for alone; which one does the server pick for a usual
            # (current) client offer? That is what the class scores (see assessment).
            with budget.phase("signatures"):
                result.tls12_signature_choice = transport.tls12_signature_choice_service(
                    host, port, protocol, implicit_tls, curves12, sni=sni, timeout=timeout)
                if (result.tls12_signature_choice is not None
                        and result.tls12_signature_choice not in SHA1_SCHEMES
                        and SHA1_SCHEMES & set(schemes12)):
                    # SHA-1 accepted and not the usual choice: is it only for a client that
                    # offers nothing else, or chosen over a SHA-2 scheme a client without
                    # RSA-PSS offers first (R3-02)?
                    result.tls12_sha1_preferred_over = transport.tls12_sha1_preference_service(
                        host, port, protocol, implicit_tls, curves12, schemes12, sni=sni,
                        timeout=timeout)
        elif _signs_tls12_key_exchange(result):
            # TLS 1.2 with a signed key exchange (ECDHE or DHE) and not one scheme measured: the
            # signatures were not checked, and the class must not drop out of the grade in
            # silence (R3-01). Recorded as not measured, which makes the scan incomplete.
            with budget.phase("signatures"):
                budget.note_failure()
    if any("_DHE_" in suite.name for suite in result.cipher_suites):
        # A DHE suite's group is a prime the server picks: measured on every scan (it is an
        # ordinary handshake), so a 1024-bit one is graded, not only reported by --active.
        with budget.phase("groups"):
            dhe_mark = budget.mark()
            bits = transport.dhe_prime_bits(host, port, protocol, implicit_tls, sni=sni,
                                            timeout=timeout)
            if bits is None and not budget.lost_since(dhe_mark):
                # A DHE suite was accepted, but no prime came back with the DHE suites offered:
                # the group is not measured -- never "no DHE group" (R11-01).
                budget.note_failure(budget.UNSUPPORTED)
        if bits == DHE_NOT_A_GROUP:
            # Parameters that are no group (a generator of 1 or p-1, an even "prime"): every
            # session's secret is one of two values -- measured, and insecure (R12-01).
            result.groups.append(KeyExchangeGroup(name=assessment.DHE_INVALID, bits=0,
                                                  protocols=["tls1_2"]))
        elif bits is not None:
            result.groups.append(dhe_group(bits))

    # From here on every TLS 1.0-1.2 probe offers what the server was measured to accept (R9).
    offer_measured(_probe_offer(result))
    supported_ids = [support.id for support in result.protocols if support.supported]
    with budget.phase("features"):
        features = transport.detect_features(
            host, port, protocol, implicit_tls, supported_ids, sni=sni, timeout=timeout
        )
        features.client_cert_requested, features.client_cert_required = (
            transport.detect_client_certificate(
                host, port, protocol, implicit_tls, supports_tls13, sni=sni, timeout=timeout
            )
        )
        features.early_data = transport.detect_early_data(
            host, port, protocol, implicit_tls, supports_tls13, sni=sni, timeout=timeout,
            post_quantum=_only_ml_kem(result),
        )
    result.features = features
    with budget.phase("features"):
        inside, unread = transport.read_inside_tls(host, port, protocol, implicit_tls, sni=sni,
                                                   timeout=timeout)
    if unread == "too-long":
        # An answer that never ended: what it would have said is not measured (R6-06).
        with budget.phase("inside-tls"):
            budget.note_failure(budget.TOO_LONG)
    elif unread == "client-certificate":
        # The server requires a client certificate: not read, said as that (R10-04).
        with budget.phase("inside-tls"):
            budget.note_failure(budget.CLIENT_CERTIFICATE)
    elif unread == "handshake":
        # A service whose handshake the tool's client did not complete, with what the scan
        # measured offered: not read, and not measured (R8-01, R9).
        with budget.phase("inside-tls"):
            budget.note_failure(budget.UNSUPPORTED)
    if inside is not None:
        result.tls_auth_mechanisms = inside.auth_mechanisms
    # Not read is said, with why (C-05, N-07): a report silent about the mechanisms inside TLS
    # read as "none weak" when nobody had looked.
    result.tls_auth_unread = unread

    with budget.phase("certificate"):
        _measure_certificate(result, host, port, sni, trust_store, active, timeout)

    if active:
        connector = None if implicit_tls else transport.starttls_connector(protocol)
        with budget.phase("active"):
            _run_active_probes(result, host, port, sni, connector, timeout, t)
    return result


#: The errors of a certificate retrieval that are the server's answer, not a failure of the
#: network: a handshake that ends without a certificate (anonymous suites only) is a fact.
_CERTIFICATE_ANSWERS = ("without a certificate",)


def _measure_certificate(
    result: EndpointResult, host: str, port: int, sni: str,
    trust_store: Optional[TrustStore], active: bool, timeout: float,
) -> None:
    """The certificate of a service that answered TLS: the chain and its trust, revocation
    (behind ``active``), DANE, CAA and the stapled OCSP response. A service that answered the
    enumeration but whose certificate could not be fetched is recorded as not measured: a
    class with nothing in it does not score, so leaving it out would raise the grade."""
    protocol, implicit_tls = result.protocol, result.implicit_tls
    supports_tls13 = any(support.id == "tls1_3" and support.supported
                         for support in result.protocols)
    features = result.features
    assert features is not None
    before = budget.mark()
    chain_ders, cert_error = transport.retrieve_certificate(
        host, port, protocol, implicit_tls, sni=sni, timeout=timeout,
        tls13_group=_tls13_group(result),
    )
    if not chain_ders and cert_error is not None and not any(
            answer in cert_error for answer in _CERTIFICATE_ANSWERS):
        # The server's own refusal (an alert) with nothing lost on the way is no failure of
        # the network: said as what it is, without the network's remedy (R9-04).
        refused = cert_error.startswith("server sent an alert") and not budget.lost_since(before)
        budget.note_failure(budget.UNSUPPORTED if refused else budget.NETWORK)
    if chain_ders and trust_store is not None and not trust_store:
        # Trust was asked for but the store holds no root (no system bundle): no chain can be
        # judged, so the certificate's trust is not measured -- never taken as fine (R5-02).
        with budget.phase("trust"):
            budget.note_failure()
    if chain_ders:
        supports_tls12 = any(support.id == "tls1_2" and support.supported
                             for support in result.protocols)
        served = [chain_ders, *transport.retrieve_alternate_certificates(
            host, port, protocol, implicit_tls, chain_ders, supports_tls13, supports_tls12,
            sni=sni, timeout=timeout)]
        candidates = []
        for ders in served:
            # The certificate must name what the client asked for: the SNI given for an
            # address (--sni), else the host -- a name, or an address matched against
            # iPAddress SANs.
            candidate, ders = _build_and_complete_chain(sni or host, ders, trust_store, timeout)
            if active:
                _check_revocation(candidate, ders, timeout, trust_store)
            dane = dns.check_dane(
                host, port, ders, pkix_valid=_pkix_valid(candidate.trust), timeout=timeout)
            if dane is not None and dane.error is not None:
                # The TLSA lookup got no answer: DANE is not measured (R4-04).
                with budget.phase("dane"):
                    budget.note_failure()
            candidates.append((candidate, ders, dane))
        # A chain this parser could not read ranks as the worst (an invalid certificate,
        # CERT-UNREADABLE): it is what some client gets, and never drops out (R4-01).
        chain, chain_ders = _keep_worst_certificate(result, candidates)
        result.caa = dns.check_caa(host, timeout)
        if result.caa is not None and result.caa.error is not None:
            with budget.phase("caa"):  # the CAA lookup got no answer: not measured
                budget.note_failure()
        stapled, stapled_response = transport.detect_ocsp_staple(
            host, port, result.protocol, result.implicit_tls, supports_tls13,
            sni=sni, timeout=timeout,
        )
        features.ocsp_stapling = stapled
        if stapled_response is not None and len(chain_ders) >= 2:
            # A stapled response is only worth its word once its signature and freshness check
            # out against the issuer; an unauthentic or stale one is recorded as invalid.
            status, status_error = authenticated_status(
                stapled_response, chain_ders[0], chain_ders[1])
            chain.stapled_ocsp = status if status_error is None else "invalid"
    elif cert_error is not None and result.error is None:
        result.error = cert_error
    if result.certificate is None:
        # TLS answered but no certificate was obtained: a published TLSA pin still goes unmet.
        _record_tlsa_pin(result, host, port, timeout)


def _signs_tls12_key_exchange(result: EndpointResult) -> bool:
    """Whether the service accepted a TLS 1.2 suite whose ServerKeyExchange is signed: ECDHE
    or DHE with a certificate (``_ECDH_anon_``/``_DH_anon_`` sign nothing, nor does static
    RSA)."""
    return any("tls1_2" in suite.protocols and ("_ECDHE_" in suite.name or "_DHE_" in suite.name)
               for suite in result.cipher_suites)


def _describe_leaf(chain: CertificateChain) -> str:
    """A chain named by its leaf: subject, key type and size (or curve)."""
    leaf = chain.leaf
    if leaf is None:
        return "?"
    key = " ".join(str(part) for part in (leaf.key_type, leaf.key_bits) if part)
    return f"{leaf.subject or '?'} ({key})" if key else (leaf.subject or "?")


def _keep_worst_certificate(
    result: EndpointResult,
    candidates: List[Tuple[CertificateChain, List[bytes], Optional[DaneInfo]]],
) -> Tuple[CertificateChain, List[bytes]]:
    """Put in ``result`` the worst of the chains the service serves (with its DANE check):
    each client gets the one its offer allows, so the weakest is what some of them get and
    what the service is graded by (N-01). The others are named in ``other_certificates``."""
    ranked = []
    for index, (chain, _ders, dane) in enumerate(candidates):
        result.certificate, result.dane = chain, dane
        ranked.append((assessment.certificate_rank(result), -index))
    worst = candidates[-max(ranked)[1]]
    result.certificate, result.dane = worst[0], worst[2]
    others = [(chain, dane) for chain, _ders, dane in candidates if chain is not worst[0]]
    result.other_certificates = [_describe_leaf(chain) for chain, _dane in others]
    result.other_certificate_chains = [chain for chain, _dane in others]
    if result.dane is None or result.dane.matches is not False:
        # A DANE sender that negotiates another key family gets another chain: if that one
        # does not match the TLSA records, delivery to it fails, whatever the kept chain does.
        # The service's DANE is as bad as its worst chain.
        result.dane = next((dane for _chain, dane in others
                            if dane is not None and dane.matches is False), result.dane)
    return worst[0], worst[1]


def _evaluate_policies(domain: str, timeout: float) -> DomainPolicies:
    """The domain-level mail policy published in DNS (SPF, DMARC, TLS-RPT, DKIM, MTA-STS, BIMI)."""
    keys, dkim_error = dkim.evaluate(domain, timeout)
    return DomainPolicies(
        spf=spf.evaluate(domain, timeout),
        dmarc=dmarc.evaluate(domain, timeout),
        tlsrpt=tlsrpt.evaluate(domain, timeout),
        mtasts=mtasts.evaluate(domain, timeout),
        dkim=keys,
        dkim_error=dkim_error,
        bimi=bimi.evaluate(domain, timeout),
    )


#: The RFC 6186 client-service SRV names -- the submission and mailbox services a domain
#: advertises to its users, each SRV record carrying the host and port to reach it on.
_CLIENT_SRV = (
    "_submissions._tcp", "_submission._tcp", "_imaps._tcp",
    "_imap._tcp", "_pop3s._tcp", "_pop3._tcp",
)


def _discover_srv_endpoints(
    domain: str, timeout: float
) -> Tuple[List[Tuple[str, int]], List[str]]:
    """The ``(host, port)`` client services a domain advertises through RFC 6186 SRV records,
    and the ones left out: targets that are not host names (see :mod:`names`), which are never
    contacted, those past :data:`MAX_SRV_SERVICES`, and every SRV name whose lookup failed --
    a lookup that did not answer is not a domain without that service, so it is the target's
    error (the scan reads as incomplete), never silence.

    Deduplicated and in a stable order; a root target (``.``, the "no service" marker) and a
    zero port are skipped. This lets a domain scan reach submission/IMAP/POP3 -- grading their
    TLS and DANE -- instead of only the inbound MX on port 25.
    """
    endpoints: List[Tuple[str, int]] = []
    invalid: List[str] = []
    seen: Set[Tuple[str, int]] = set()
    for service in _CLIENT_SRV:
        records, error = dns.query_srv_records(f"{service}.{domain}", timeout)
        if error is not None:
            invalid.append(f"{service}.{domain} (lookup failed: {error})")
        for target, port in records:
            key = (target.lower(), port)
            if not target or not port or key in seen:
                continue
            seen.add(key)
            problem = hostname_problem(target)
            if problem is not None:
                invalid.append(f"{target!r} ({problem})")
            elif len(endpoints) < MAX_SRV_SERVICES:
                endpoints.append((target, port))
            else:
                invalid.append(f"{target}:{port} (beyond the first {MAX_SRV_SERVICES} services)")
    return endpoints, invalid


#: The MTA-STS policy is served over implicit TLS on 443 (RFC 8461 3.3).
_MTASTS_HTTPS_PORT = 443


def _completion_could_validate(chain: CertificateChain) -> bool:
    """Whether the missing issuer is all that may keep ``chain`` from validating: it names the
    host, no certificate is outside its dates, no signature already checked is broken, and
    the leaf can authenticate a server at all (EKU, KeyUsage, an RSA key no one forges: R8-03)."""
    now = time.time()
    leaf = chain.leaf
    forged = any(assessment.forgeable_exponent(cert) and (index == 0 or not cert.is_self_signed)
                 for index, cert in enumerate(chain.certificates))
    return (chain.hostname_matches is True and chain.signatures_valid is not False
            and not forged  # an intermediate anyone signs as: no issuer mends it (R9-01)
            and not (leaf is not None and assessment.authenticates_no_server(leaf))
            and not any(cert.is_expired(now) or cert.is_not_yet_valid(now)
                        for cert in chain.certificates))


def _mtasts_cert_findings(
    domain: str, policies: Optional[DomainPolicies], trust_store: Optional[TrustStore],
    timeout: float, t: Optional[Translator] = None,
) -> List[Finding]:
    """A finding when the MTA-STS policy endpoint's certificate is not valid for the policy host.

    RFC 8461 3.3 requires the policy be served over HTTPS with a certificate that validates for
    the policy host and chains to a trusted CA; a sender discards a policy it cannot authenticate,
    so an invalid certificate makes MTA-STS silently protect nothing. Skipped without a trust store
    (nothing to validate against) or when no policy was fetched.

    A retrieval that got no answer -- a timeout, a cut, a server that accepted and said nothing
    (:func:`webclient.undetermined`) -- is not a certificate that fails to validate: whether the
    policy is authentic is not known. It is DOMAIN-LOOKUP-FAILED (the domain reads as not
    completely scanned) and the policy is then neither authenticated nor refuted (R5-01 of
    mail-BC). A refused connection or a TLS alert is the server's answer: no valid certificate.
    """
    mtasts_policy = policies.mtasts if policies is not None else None
    if not trust_store or mtasts_policy is None or not mtasts_policy.policy_fetched:
        # No store (--no-trust, or none on the system): no chain can be judged -- the policy's
        # authenticity is not measured, never "not valid" (R6-02).
        return []
    host = f"mta-sts.{domain}"
    before = budget.mark()
    ders, error = transport.retrieve_certificate(
        host, _MTASTS_HTTPS_PORT, "smtp", True, sni=host, timeout=timeout
    )
    # The retrieval is a probe: what the network layer recorded as lost (a read that timed out,
    # a cut) is no answer, whatever its error says; a refused connection is the server's.
    lost = budget.lost_since(before) and "refused" not in (error or "")
    if not ders and (lost or webclient.undetermined(error)):
        return [domain_findings.lookup_failed_finding(
            "DOMAIN-LOOKUP-FAILED",
            [f"MTA-STS policy certificate ({host}:{_MTASTS_HTTPS_PORT}): {error}"], t)]
    if ders:
        chain, _completed = _build_and_complete_chain(host, ders, trust_store, timeout)
        leaf = chain.leaf
        unusable = leaf is not None and assessment.authenticates_no_server(leaf)
        if chain.trust is TrustStatus.TRUSTED and chain.hostname_matches and not unusable:
            # Authenticated: the policy is genuine. A leaf that authenticates no server (an EKU
            # without serverAuth, a key anyone signs as) is not, whatever its chain (R8-02).
            return []
        if chain.aia_unanswered and _completion_could_validate(chain):
            # The chain needed an intermediate named by AIA, no URL answered, and nothing else
            # is wrong with it: a client that completes by AIA may well validate it. Not known
            # -- never "not valid" (R6-01). A name, a date or a signature that is already wrong
            # is not changed by any intermediate: not valid, whatever AIA does (R7-02).
            return [domain_findings.lookup_failed_finding(
                "DOMAIN-LOOKUP-FAILED",
                [f"MTA-STS policy certificate ({host}:{_MTASTS_HTTPS_PORT}): "
                 "the intermediate named by AIA did not answer"], t)]
    # No certificate obtained, or one that does not validate for the policy host: the policy
    # cannot be authenticated, so a sender discards it (RFC 8461 3.3) and it protects nothing.
    # Failing closed here is deliberate -- the policy fetch itself completed a TLS handshake, so
    # an attacker who forged the policy and then refused this validation connection must not
    # thereby suppress the finding and pass a require-MTA-STS check.
    return [make_finding(t, "MTASTS-POLICY-CERT-INVALID", Severity.HIGH, host=host)]


def _scan_within_budget(
    host: str, port: int, timeout: float, active: bool, sni: Optional[str],
    trust_store: Optional[TrustStore], t: Optional[Translator],
) -> EndpointResult:
    """:func:`scan_endpoint` under the service's time limit (:mod:`budget`), with what could
    not be measured -- a probe that kept failing for a network reason, or the limit reached --
    written into the result as ``incomplete``/``unmeasured``. A service nothing answered on is
    unreachable, not incomplete."""
    with budget.limit(budget.service_seconds(timeout)) as limit:
        endpoint = scan_endpoint(
            host, port, timeout, active=active, sni=sni, trust_store=trust_store, t=t
        )
    if endpoint.reachable and limit.unmeasured:
        endpoint.incomplete = True
        endpoint.unmeasured = list(limit.unmeasured)
        endpoint.unmeasured_causes = dict(limit.causes)
    return endpoint


def _probe_and_grade(
    host: str, port: int, policy: Policy, timeout: float, active: bool,
    sni: Optional[str], trust_store: Optional[TrustStore],
    profiles: Sequence[compliance.Profile] = (), retries: int = 1,
    t: Optional[Translator] = None,
) -> EndpointResult:
    """Probe one service, grade it, and measure it against each profile, in place.

    ``retries`` is the maximum number of attempts while the service stays unreachable: a
    transient failure (a dropped SYN, a momentary timeout) then gets another try instead of
    being reported as down. ``t`` translates the findings' remediations.
    """
    endpoint = _scan_within_budget(host, port, timeout, active, sni, trust_store, t)
    attempts = 1
    while not endpoint.reachable and attempts < retries:
        attempts += 1
        endpoint = _scan_within_budget(host, port, timeout, active, sni, trust_store, t)
    assessment.assess(endpoint, policy, t)
    # profiles run after grading, so the strength/classes they read are populated; the
    # mail-conformance profiles are domain-level and judged once per target, not here
    # A service that could not be scanned is judged against no standard: there is nothing
    # to judge, and it is said once, as unreachable (its error), not once per standard.
    endpoint.compliance = [
        compliance.evaluate_profile(endpoint, profile, t)
        for profile in profiles if profile.kind != "mail-conformance"
    ] if endpoint.reachable else []
    return endpoint


def scan_target(
    target: MailTarget, policy: Policy, timeout: float = DEFAULT_TIMEOUT, active: bool = False,
    sni: Optional[str] = None, trust_store: Optional[TrustStore] = None,
    profiles: Sequence[compliance.Profile] = (), retries: int = 1,
    t: Optional[Translator] = None,
) -> MailTargetResult:
    """Resolve a target to its hosts, probe and grade every service, and read its policy.

    The domain findings come out sorted worst-first, and the DNS records that would close them
    are attached (:func:`policy_findings.build_dns_records`). ``t`` is the run's translator.
    """
    with budget.limit(budget.domain_seconds(timeout)) as lookup:
        hosts, mx_records, error = _resolve_hosts(target, timeout)
    error = _limit_reached(lookup, error, "the MX lookup")
    endpoints: List[EndpointResult] = []
    scanned: Set[Tuple[str, int]] = set()
    for host in hosts:
        for port in target.ports:
            endpoints.append(
                _probe_and_grade(host, port, policy, timeout, active, sni, trust_store,
                                 profiles, retries, t))
            scanned.add((host.lower(), port))
    if target.discover_mx:
        # a domain also advertises its client services (submission/IMAP/POP3) via RFC 6186
        # SRV records; probe those too, so their TLS and DANE are graded, not just the MX.
        with budget.limit(budget.domain_seconds(timeout)) as discovery:
            srv_endpoints, invalid_srv = _discover_srv_endpoints(target.host, timeout)
        error = _limit_reached(discovery, error, "the SRV discovery")
        if invalid_srv:
            error = "; ".join(filter(None, [
                error, "SRV services not scanned: " + ", ".join(invalid_srv)]))
        for host, port in srv_endpoints:
            if (host.lower(), port) not in scanned:
                # discovered hosts carry their own name, so no SNI override is applied
                endpoints.append(
                    _probe_and_grade(host, port, policy, timeout, active, None, trust_store,
                                     profiles, retries, t))
                scanned.add((host.lower(), port))
    with budget.limit(budget.domain_seconds(timeout)) as checks:
        policies, findings = _domain_checks(
            target, hosts, mx_records, trust_store, timeout, t)
    error = _limit_reached(checks, error, "the domain checks")
    # the engine's words (each item's ``items_detail``): the error is said in the reader's
    # language where it is shown, and kept as recorded for --reanalyse (R20-06)
    failed = [item for finding in findings if finding.id in domain_findings.LOOKUP_FAILED_FINDINGS
              for item in finding.items_detail]
    if failed:
        # Not "absent": not checked. The target reads as not completely scanned (exit 3).
        error = "; ".join(filter(None, [
            error, "lookups or requests without an answer: " + "; ".join(failed)]))
    findings.sort(key=lambda finding: severity_rank(finding.severity))
    result = MailTargetResult(
        target=target,
        mx_records=mx_records,
        endpoints=endpoints,
        policies=policies,
        findings=findings,
        error=error,
        mx_lookup_failed=target.discover_mx and not hosts and not mx_records and bool(
            error) and _MX_LOOKUP_FAILED in (error or ""),
    )
    # mail-conformance profiles read the whole domain result (policy layer + exchangers)
    # A domain-level standard is judged where the target was scanned: on its policy layer,
    # or -- on a bare host:port, where it does not apply -- as not assessed, with why (rules
    # 26 and 32). A target of which nothing was scanned is judged against nothing.
    result.compliance = [
        compliance.evaluate_domain_profile(result, profile, t)
        for profile in profiles if profile.kind == "mail-conformance"
    ] if not policy_findings.target_not_scanned(result) else []
    result.dns_records = policy_findings.build_dns_records(result, t)
    result.verdict = assessment.target_verdict(result)
    return result


def _limit_reached(limit: budget.Budget, error: Optional[str], what: str) -> Optional[str]:
    """``error``, with a word added when ``what`` ran out of time (or the scan was cancelled)
    before it finished: whatever it did not get to is then not a statement about the domain,
    and the target reads as not completely scanned (the run exits 3)."""
    why = limit.expired()
    if why is None:
        return error
    return "; ".join(filter(None, [error, f"{what} did not finish: {why}"]))


def _domain_checks(
    target: MailTarget, hosts: List[str], mx_records: List[MxRecord],
    trust_store: Optional[TrustStore], timeout: float, t: Optional[Translator],
) -> Tuple[Optional[DomainPolicies], List[Finding]]:
    """The domain-level policy and findings of a domain target (none for a pinned host)."""
    policies = _evaluate_policies(target.host, timeout) if target.discover_mx else None
    findings = (policy_findings.assess_policies(
        policies, t, accepts_mail=not domain_findings.is_null_mx(mx_records))
        if policies is not None else [])
    if target.discover_mx:
        findings += domain_findings._fcrdns_findings(hosts, timeout, t)
        findings += domain_findings._dnssec_findings(target.host, mx_records, timeout, t)
        findings += domain_findings._mtasts_mx_findings(policies, mx_records, t)
        certificate_findings = _mtasts_cert_findings(
            target.host, policies, trust_store, timeout, t)
        findings += certificate_findings
        mtasts_policy = policies.mtasts if policies is not None else None
        if mtasts_policy is not None and mtasts_policy.policy_fetched:
            unanswered = any(finding.id == "DOMAIN-LOOKUP-FAILED"
                             for finding in certificate_findings)
            if not trust_store:
                mtasts_policy.authentication_note = "no-store"  # not checked: no roots
            elif unanswered:
                mtasts_policy.authentication_note = "no-answer"  # its certificate never came
            else:
                # Retrieved and judged: authenticated or not.
                mtasts_policy.authenticated = not certificate_findings
        findings += domain_findings._dmarc_external_rua_findings(
            target.host, policies, timeout, t)
        findings += domain_findings._mx_findings(mx_records, t)
        findings += domain_findings._mx_cname_findings(mx_records, timeout, t)
        findings += domain_findings._srv_findings(target.host, timeout, t)
        findings += domain_findings._autoconfig_findings(target.host, timeout, t)
        findings += domain_findings._autodiscover_findings(target.host, timeout, t)
        findings += domain_findings._autodiscover_srv_findings(target.host, timeout, t)
    return policies, domain_findings.merge_lookup_failed(findings)


def scan(
    targets: Sequence[MailTarget],
    timeout: float = DEFAULT_TIMEOUT,
    language: str = "en",
    plugins: Sequence[Plugin] = (),
    active: bool = False,
    config: Optional[Path] = None,
    concurrency: int = 1,
    sni: Optional[str] = None,
    ca_bundle: Optional[str] = None,
    no_trust: bool = False,
    profiles: Sequence[compliance.Profile] = (),
    retries: int = 1,
    dns_servers: Optional[Sequence[str]] = None,
    progress: Optional[Callable[[MailTargetResult], None]] = None,
    cancel: Optional[threading.Event] = None,
) -> MailScanReport:
    """Scan every target, returning one graded report.

    ``plugins`` are the loaded detections: they run *after* every service is
    graded, so one -- absent, broken or third-party -- can add report items but
    cannot move the grade (see :mod:`mail_server_checker.plugins`). ``active`` turns
    on the crafted, disruptive probes -- off by default; only for services you may test.
    ``config`` loads the grading policy from a custom ``algorithms.json`` instead of the
    bundled one. ``concurrency`` scans that many targets at once (each target is
    independent I/O); the results keep the order the targets were given in. The
    certificate chain is validated against the system CA bundle by default, ``ca_bundle``
    for a custom one, or none at all when ``no_trust`` is set. ``retries`` gives an
    unreachable service that many attempts before it is reported as down. ``dns_servers``
    overrides the resolver every DNS lookup uses (MX, SPF/DKIM/DMARC, DANE, DNSSEC), instead
    of the system one; it is restored afterwards so it never leaks past this scan.
    ``progress``, when given, is called with each target's result as soon as that target
    finishes (from the worker that scanned it, so it must be thread-safe) -- how the web
    front end shows real progress, target by target, instead of all at the end. ``cancel``,
    once set, stops every probe still running or to come (the web sets it when a job reaches
    its time limit): what was not measured is reported as such (see :mod:`budget`).
    """
    policy = Policy.load(path=config, language=language)
    trust_store = None if no_trust else load_trust_store(ca_bundle)
    t = Translator(language, MESSAGES)

    def one(target: MailTarget) -> MailTargetResult:
        try:
            result = scan_target(target, policy, timeout, active=active, sni=sni,
                                 trust_store=trust_store, profiles=profiles, retries=retries,
                                 t=t)
        except Exception as exc:  # the last line of defence: see _crashed
            result = _crashed(target, exc)
        if progress is not None:
            progress(result)
        return result

    dns.configure_resolvers(dns_servers)
    inherited = budget.cancellation()  # a caller that runs the CLI on a thread (MCP) set one
    cancel = cancel or inherited
    budget.set_cancel(cancel)
    try:
        if concurrency > 1 and len(targets) > 1:
            # The resolver override and the connection filter (see egress) are per thread:
            # each worker of the pool is given the caller's as it starts, and the pool's
            # threads end with the pool, so they end with them.
            # The workers always get a cancellation, so Ctrl+C can set it: the pool waits for
            # them before the interruption goes on, and they stop at their next probe instead
            # of finishing their targets.
            stop = cancel or threading.Event()
            with ThreadPoolExecutor(max_workers=concurrency, initializer=_worker_setup,
                                    initargs=(dns_servers, egress.current_filter(),
                                              stop)) as pool:
                try:
                    results = list(pool.map(one, targets))
                except KeyboardInterrupt:
                    stop.set()
                    raise
        else:
            results = [one(target) for target in targets]
    finally:
        dns.configure_resolvers(None)
        budget.set_cancel(inherited)
    run_plugins(results, plugins, t)
    _run_fleet_checks(results, policy, plugins, t)
    # The plugins appended their findings after the grade sorted the engine's own: one final
    # worst-first ordering here, and every report -- text, HTML, CSV, SARIF -- preserves it.
    for result in results:
        for endpoint in result.endpoints:
            endpoint.findings.sort(key=lambda finding: severity_rank(finding.severity))
            endpoint.vulnerabilities.sort(key=lambda match: severity_rank(match.severity))
    return MailScanReport(
        results=results, summary=summarise(results),
        profiles_evaluated=[profile.id for profile in profiles],
        scanned_at=now_iso(), policy=policy.identity(), active_probes=active,
        trust_evaluated=bool(trust_store),
    )


def _crashed(target: MailTarget, exc: Exception) -> MailTargetResult:
    """The result of a target whose scan raised: an error of THAT target, so the other targets
    of the run keep their results (a crash used to end the whole run, and in the web the whole
    job). Every reply of a server is parsed defensively, so this is a bug of the tool, never a
    verdict. The target reads as not scanned, which makes the run exit 3, with the tool's own
    sentence -- every format says it in the reader's language, naming the target, never with a
    traceback nor Python's words as the reason (R21-03); what the exception said, for whoever
    debugs it, follows the target in the engine's text, which the JSON keeps as
    ``error_detail`` -- never the name of its class (R23-mail-13)."""
    return MailTargetResult(
        target=target,
        error=f"{INTERNAL_ERROR} {target.raw}: {exc}" if str(exc) else
        f"{INTERNAL_ERROR} {target.raw}")


def _worker_setup(
    dns_servers: Optional[Sequence[str]], refuse: Optional[egress.Refuse],
    cancel: Optional[threading.Event] = None,
) -> None:
    """Give one worker of the scan's pool the calling thread's per-thread settings."""
    dns.configure_resolvers(dns_servers)
    egress.set_filter(refuse)
    budget.set_cancel(cancel)


#: The verdicts that need somebody's attention: everything that is not secure or acceptable,
#: INCLUDING an unjudgeable or errored service -- so the summary's counts add up to the
#: services scanned and nothing vanishes between "secure" and "need action".
NEED_ACTION_VERDICTS = (Verdict.WEAK, Verdict.INSECURE, Verdict.UNKNOWN, Verdict.ERROR)


def summarise(results: Sequence[MailTargetResult]) -> ScanSummary:
    """The whole run in numbers: counts by verdict, grade and severity, the most widespread
    findings and vulnerabilities (most common first), and the mean score of the graded
    services. Every report opens with these."""
    summary = ScanSummary(targets_scanned=len(results))
    by_verdict: Counter[str] = Counter()
    by_grade: Counter[str] = Counter()
    by_severity: Counter[str] = Counter()
    by_finding: Counter[str] = Counter()
    by_vulnerability: Counter[str] = Counter()
    scores: List[int] = []
    for result in results:
        by_severity.update(finding.severity.value for finding in result.findings)
        by_finding.update(finding.id for finding in result.findings)
        for endpoint in result.endpoints:
            summary.services_scanned += 1
            if endpoint.reachable:
                summary.reachable += 1
            else:
                summary.unreachable += 1
            by_verdict[endpoint.verdict.value] += 1
            if endpoint.grade:
                by_grade[endpoint.grade] += 1
            if endpoint.incomplete:
                # Its score covers only what was measured -- a ceiling, not a figure -- so it
                # is left out of the mean (and counted apart) rather than flattering it.
                summary.incomplete += 1
            elif endpoint.score is not None and endpoint.reachable:
                scores.append(endpoint.score.final_score)
            counted = [match for match in endpoint.vulnerabilities
                       if match.counts_against_the_server]
            if counted:
                summary.vulnerable += 1
            by_severity.update(finding.severity.value for finding in endpoint.findings)
            by_severity.update(match.severity.value for match in counted)
            by_finding.update(finding.id for finding in endpoint.findings)
            by_vulnerability.update(match.id for match in endpoint.vulnerabilities)
    summary.by_verdict = dict(by_verdict)
    summary.by_grade = dict(by_grade)
    summary.by_severity = dict(by_severity)
    summary.by_finding = dict(by_finding.most_common())
    summary.by_vulnerability = dict(by_vulnerability.most_common())
    summary.average_score = round(sum(scores) / len(scores), 1) if scores else None
    return summary


def _run_fleet_checks(
    results: Sequence[MailTargetResult], policy: Policy, plugins: Sequence[Plugin],
    t: Optional[Translator] = None,
) -> None:
    """Run the checks that need more than one service, once the scan is done.

    Some problems are not a property of a service: a certificate is only
    "shared" relative to another one, so this cannot be found while a single
    target is scanned, however the per-service interface is shaped. Every mail
    service across the scan becomes one entry in the fleet view, addressed as the
    report names it (``host:port``); a fleet finding is inserted at the front of
    that service's findings, because a shared key changes how everything below it
    should be read.
    """
    if not any(plugin.kind == "fleet" for plugin in plugins):
        return

    by_address: Dict[str, List[EndpointResult]] = {}
    servers: List[ScannedServer] = []
    for result in results:
        for endpoint in result.endpoints:
            address = f"{endpoint.host}:{endpoint.port}"
            by_address.setdefault(address, []).append(endpoint)
            servers.append(
                ScannedServer(
                    target=address,
                    label=result.target.label or "",
                    view=ServerView.from_endpoint(endpoint, result)
                    if endpoint.reachable
                    else ServerView(),
                )
            )
    fleet = FleetView(policy=policy, servers=servers)

    for address, findings in run_fleet(plugins, fleet, t).items():
        for endpoint in by_address.get(address, ()):
            for finding in reversed(findings):
                endpoint.findings.insert(0, finding)
