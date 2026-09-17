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

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple

from . import (
    assessment,
    bimi,
    compliance,
    dkim,
    dmarc,
    dns,
    domain_findings,
    mtasts,
    policy_findings,
    spf,
    tlsrpt,
    transport,
    webclient,
)
from .models import (
    CertificateChain,
    DomainPolicies,
    EndpointResult,
    Finding,
    MailScanReport,
    MailTarget,
    MailTargetResult,
    MxRecord,
    ProtocolSupport,
    RevocationStatus,
    Severity,
    TrustStatus,
    VulnerabilityMatch,
    is_ip_literal,
)
from .pki.certificates import (
    TrustStore,
    build_certificate_chain,
    complete_chain_via_aia,
    load_trust_store,
)
from .pki.crl import check_crl
from .pki.ocsp import authenticated_status, check_ocsp
from .plugins import FleetView, Plugin, ScannedServer, ServerView
from .plugins.runner import run_fleet, run_plugins
from .policy import Policy
from .relay import check_open_relay, check_user_enumeration
from .starttls import DEFAULT_TIMEOUT
from .starttls_injection import check_starttls_injection
from .targets import service_for_port
from .tls.active import check_ccs_injection, check_heartbleed
from .tls.probe import Connect
from .tls.robot import check_robot
from .tls.tls12 import probe_client_renegotiation, probe_dh_parameters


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
        return [target.host], [], error  # lookup failed: fall back to the name itself
    if len(records) == 1 and records[0].exchange == "":
        return [], records, None  # null MX: the domain accepts no mail
    # De-duplicate exchangers case-insensitively: a domain may list the same host under several
    # MX records (or differing case), and scanning it twice yields duplicate endpoints -- wasted
    # work, and identical (host,port) series that make the OpenMetrics exposition invalid.
    hosts: List[str] = []
    seen: Set[str] = set()
    for record in records:
        if record.exchange and record.exchange.lower() not in seen:
            seen.add(record.exchange.lower())
            hosts.append(record.exchange)
    if not hosts:
        hosts = [target.host]  # no usable MX: the domain is its own exchanger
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


def _check_revocation(chain: CertificateChain, ders: List[bytes], timeout: float) -> None:
    """Ask the leaf's OCSP responder and CRL whether it is revoked (an active check).

    Needs the issuer (``ders[1]``) to name the leaf and to authenticate the answer, so a
    chain shorter than two, or one whose leaf advertises neither an OCSP nor a CRL URL, is
    left unchecked. Only an authentic answer is trusted (see ``pki/ocsp.py``/``pki/crl.py``).
    """
    leaf = chain.leaf
    if leaf is None or len(ders) < 2 or not (leaf.ocsp_url or leaf.crl_urls):
        return
    revocation = RevocationStatus(checked=True)
    if leaf.ocsp_url:
        revocation.ocsp, revocation.error = check_ocsp(ders[0], ders[1], leaf.ocsp_url, timeout)
    if leaf.crl_urls:
        revocation.crl, crl_error = check_crl(ders[0], ders[1], leaf.crl_urls[0], timeout)
        revocation.error = revocation.error or crl_error
    chain.revocation = revocation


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
        extended, fetched = complete_chain_via_aia(
            ders, lambda url: webclient.http_request(url, "GET", timeout)[0]
        )
        if fetched:
            ders = extended
            chain = build_certificate_chain(host, ders, trust_store)
            chain.aia_completed = True
    return chain, ders


def _run_active_probes(
    result: EndpointResult, host: str, port: int, sni: str,
    connect: Optional[Connect], timeout: float,
) -> None:
    """Send the crafted, potentially disruptive probes and fold any confirmed *live*
    vulnerability into the endpoint. Only reached behind ``--active``. ``connect`` is the
    STARTTLS connector for a STARTTLS service, or ``None`` for an implicit-TLS port.
    """
    heartbleed = check_heartbleed(host, port, sni, timeout, connect=connect)
    if heartbleed.vulnerable:
        result.vulnerabilities.append(VulnerabilityMatch(
            id="HEARTBLEED", name="Heartbleed", severity=Severity.CRITICAL,
            description="The server leaked memory in response to a malformed TLS heartbeat.",
            remediation="Upgrade OpenSSL to 1.0.1g or later and rotate the key and certificate.",
            references=["CVE-2014-0160"], evidence=[heartbleed.detail]))
    ccs = check_ccs_injection(host, port, sni, timeout, connect=connect)
    if ccs.vulnerable:
        result.vulnerabilities.append(VulnerabilityMatch(
            id="CCS-INJECTION", name="ChangeCipherSpec injection", severity=Severity.HIGH,
            description="The server accepted an early ChangeCipherSpec, so an active attacker "
                        "can force a handshake keyed from an empty secret.",
            remediation="Patch OpenSSL to 1.0.1h or later (CVE-2014-0224).",
            references=["CVE-2014-0224"], evidence=[ccs.detail]))
    robot = check_robot(host, port, sni, timeout, connect=connect)
    if robot.vulnerable:
        result.vulnerabilities.append(VulnerabilityMatch(
            id="ROBOT", name="ROBOT (Bleichenbacher oracle)", severity=Severity.HIGH,
            description="The server distinguishes valid from invalid PKCS#1 v1.5 padding, an "
                        "oracle that lets a captured RSA-key-exchange session be decrypted.",
            remediation="Disable RSA key exchange (offer only ECDHE/DHE), or patch the stack.",
            references=["CVE-2017-13099"], evidence=[robot.detail]))
    reneg = probe_client_renegotiation(host, port, sni, timeout, connect=connect)
    if reneg.accepted and not reneg.secure:
        result.vulnerabilities.append(VulnerabilityMatch(
            id="INSECURE-RENEGOTIATION", name="Insecure renegotiation", severity=Severity.HIGH,
            description="The server renegotiates on demand without RFC 5746, allowing a "
                        "man in the middle to inject a plaintext prefix.",
            remediation="Enable RFC 5746 secure renegotiation, or disable renegotiation.",
            references=["CVE-2009-3555"], evidence=[reneg.detail]))
    elif reneg.accepted:
        result.vulnerabilities.append(VulnerabilityMatch(
            id="CLIENT-RENEGOTIATION", name="Client-initiated renegotiation", severity=Severity.LOW,
            description="The server permits client-initiated renegotiation, a denial-of-service "
                        "amplifier (one cheap client message forces an expensive handshake).",
            remediation="Disable client-initiated renegotiation.",
            references=["CVE-2011-1473"], evidence=[reneg.detail]))
    dh_bits = probe_dh_parameters(host, port, sni, timeout, connect=connect)
    if dh_bits is not None and dh_bits <= 1024:
        result.vulnerabilities.append(VulnerabilityMatch(
            id="LOGJAM", name="Logjam (weak DH parameters)", severity=Severity.HIGH,
            description=f"The server negotiates a {dh_bits}-bit finite-field DH group, small "
                        "enough for a precomputation attack to recover the session key.",
            remediation="Use a 2048-bit or larger DH group, or prefer ECDHE.",
            references=["CVE-2015-4000"], evidence=[f"{dh_bits}-bit DH prime"]))
    elif dh_bits is not None and dh_bits < 2048:
        result.findings.append(Finding(
            id="WEAK-DH", severity=Severity.MEDIUM, title="Weak DH parameters",
            description=f"The server's finite-field DH group is {dh_bits} bits; use 2048 or more.",
            items=[f"{dh_bits}-bit DH prime"]))

    if connect is not None:  # a STARTTLS service: implicit TLS has no STARTTLS to inject into
        injection = check_starttls_injection(host, port, result.protocol, timeout=timeout)
        if injection.vulnerable:
            result.vulnerabilities.append(VulnerabilityMatch(
                id="STARTTLS-INJECTION", name="STARTTLS command injection", severity=Severity.HIGH,
                description="The server did not discard data buffered before the TLS handshake, "
                            "so an on-path attacker can inject commands that run inside the "
                            "encrypted, authenticated session (the STARTTLS plaintext-injection "
                            "flaw).",
                remediation="Upgrade the mail server; a patched one discards any input received "
                            "between the STARTTLS command and the TLS handshake.",
                references=["CVE-2011-1575", "CVE-2021-38371"],
                evidence=[injection.detail or ""]))

    if result.protocol == "smtp":
        relay = check_open_relay(host, port, timeout=timeout)
        if relay.is_open:
            result.vulnerabilities.append(VulnerabilityMatch(
                id="OPEN-RELAY", name="Open mail relay", severity=Severity.CRITICAL,
                description="The server accepted mail from an external sender to an external "
                            "recipient, so it can be abused to send spam in the domain's name.",
                remediation="Restrict relaying to authenticated clients and the server's own "
                            "domains; reject an external-to-external RCPT.",
                references=["RFC 5321"], evidence=[relay.detail]))
        enumeration = check_user_enumeration(host, port, timeout=timeout)
        if enumeration.vrfy_open:
            result.vulnerabilities.append(VulnerabilityMatch(
                id="SMTP-VRFY-ENABLED", name="SMTP VRFY user enumeration", severity=Severity.LOW,
                description="The server confirms recipients with VRFY, so an attacker can "
                            "enumerate valid addresses for spear-phishing or spam.",
                remediation="Disable VRFY (return 252 or 502).",
                references=["RFC 5321"], evidence=[enumeration.detail]))
        if enumeration.expn_open:
            result.vulnerabilities.append(VulnerabilityMatch(
                id="SMTP-EXPN-ENABLED", name="SMTP EXPN user enumeration", severity=Severity.LOW,
                description="The server expands mailing lists with EXPN, leaking their members.",
                remediation="Disable EXPN (return 252 or 502).",
                references=["RFC 5321"], evidence=[enumeration.detail]))


def scan_endpoint(
    host: str, port: int, timeout: float = DEFAULT_TIMEOUT, active: bool = False,
    sni: Optional[str] = None, trust_store: Optional[TrustStore] = None,
) -> EndpointResult:
    """Probe one mail service: STARTTLS status, TLS offer, certificate and DANE.

    ``active`` adds the crafted, potentially disruptive probes (Heartbleed, CCS,
    ROBOT, renegotiation, Logjam) -- off by default; only for a service you may test.
    ``sni`` overrides the name sent in the TLS SNI extension -- for auditing a
    specific address (given as an IP, which carries no SNI) with the name the server
    expects; by default it is the host, or empty for a bare IP. ``trust_store`` is the
    CA bundle the presented chain is validated against; ``None`` skips trust evaluation.
    """
    protocol, implicit_tls = service_for_port(port)
    result = EndpointResult(host=host, port=port, protocol=protocol, implicit_tls=implicit_tls)
    if sni is None:
        sni = "" if is_ip_literal(host) else host

    if not implicit_tls:
        negotiation = transport.negotiate(protocol, host, port, timeout)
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
            result.dane_downgrade = dns.has_authenticated_tlsa(host, port, timeout)
            return result

    enumeration = transport.enumerate_service(
        host, port, protocol, implicit_tls, sni=sni, timeout=timeout
    )
    result.protocols = enumeration.protocols
    result.cipher_suites = enumeration.cipher_suites
    result.reachable = result.reachable or enumeration.reachable
    if enumeration.error is not None and result.error is None:
        result.error = enumeration.error

    # SSL 2.0 uses its own framing, so it is probed separately and folded in as a version (its
    # own grade cap and the DROWN vulnerability then apply through the normal path). An
    # SSL-2.0-ONLY server answers nothing on the TLS enumeration, so the probe runs BEFORE the
    # reachability gate and counts as reachable -- otherwise a DROWN-exposed server would be
    # reported as merely unreachable instead of a critical finding and an F.
    sslv2 = transport.detect_sslv2(host, port, protocol, implicit_tls, timeout)
    if sslv2.supported:
        result.protocols.append(ProtocolSupport(name="SSL 2.0", id="ssl2", supported=True))
        result.sslv2_export_ciphers = sslv2.export_ciphers
        result.reachable = True

    if not result.reachable:
        result.dane_downgrade = dns.has_authenticated_tlsa(host, port, timeout)
        return result  # nothing answered on TLS or SSL 2.0: no certificate to fetch

    supports_tls13 = any(protocol_support.id == "tls1_3" and protocol_support.supported
                         for protocol_support in result.protocols)
    if supports_tls13:
        groups, post_quantum, _groups_error = transport.enumerate_groups_service(
            host, port, protocol, implicit_tls, sni=sni, timeout=timeout
        )
        result.groups = groups
        result.post_quantum = post_quantum
        result.signature_algorithms, _sig_error = transport.enumerate_signatures_service(
            host, port, protocol, implicit_tls, sni=sni, timeout=timeout
        )

    supported_ids = [support.id for support in result.protocols if support.supported]
    features = transport.detect_features(
        host, port, protocol, implicit_tls, supported_ids, sni=sni, timeout=timeout
    )
    features.client_cert_requested, features.client_cert_required = (
        transport.detect_client_certificate(
            host, port, protocol, implicit_tls, supports_tls13, sni=sni, timeout=timeout
        )
    )
    features.early_data = transport.detect_early_data(
        host, port, protocol, implicit_tls, supports_tls13, sni=sni, timeout=timeout
    )
    result.features = features

    chain_ders, cert_error = transport.retrieve_certificate(
        host, port, protocol, implicit_tls, sni=sni, timeout=timeout
    )
    if chain_ders:
        chain, chain_ders = _build_and_complete_chain(host, chain_ders, trust_store, timeout)
        result.certificate = chain
        if active:
            _check_revocation(chain, chain_ders, timeout)
        result.dane = dns.check_dane(
            host, port, chain_ders, pkix_valid=_pkix_valid(chain.trust), timeout=timeout
        )
        result.caa = dns.check_caa(host, timeout)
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
        result.dane_downgrade = dns.has_authenticated_tlsa(host, port, timeout)

    if active:
        connector = None if implicit_tls else transport.starttls_connector(protocol)
        _run_active_probes(result, host, port, sni, connector, timeout)
    return result


def _evaluate_policies(domain: str, timeout: float) -> DomainPolicies:
    """The domain-level mail policy published in DNS (SPF, DMARC, TLS-RPT, DKIM, MTA-STS, BIMI)."""
    return DomainPolicies(
        spf=spf.evaluate(domain, timeout),
        dmarc=dmarc.evaluate(domain, timeout),
        tlsrpt=tlsrpt.evaluate(domain, timeout),
        mtasts=mtasts.evaluate(domain, timeout),
        dkim=dkim.evaluate(domain, timeout),
        bimi=bimi.evaluate(domain, timeout),
    )


#: The RFC 6186 client-service SRV names -- the submission and mailbox services a domain
#: advertises to its users, each SRV record carrying the host and port to reach it on.
_CLIENT_SRV = (
    "_submissions._tcp", "_submission._tcp", "_imaps._tcp",
    "_imap._tcp", "_pop3s._tcp", "_pop3._tcp",
)


def _discover_srv_endpoints(domain: str, timeout: float) -> List[Tuple[str, int]]:
    """The ``(host, port)`` client services a domain advertises through RFC 6186 SRV records.

    Deduplicated and in a stable order; a root target (``.``, the "no service" marker) and a
    zero port are skipped. This lets a domain scan reach submission/IMAP/POP3 -- grading their
    TLS and DANE -- instead of only the inbound MX on port 25.
    """
    endpoints: List[Tuple[str, int]] = []
    seen: Set[Tuple[str, int]] = set()
    for service in _CLIENT_SRV:
        records, _error = dns.query_srv_records(f"{service}.{domain}", timeout)
        for target, port in records:
            key = (target.lower(), port)
            if target and port and key not in seen:
                seen.add(key)
                endpoints.append((target, port))
    return endpoints


#: The MTA-STS policy is served over implicit TLS on 443 (RFC 8461 3.3).
_MTASTS_HTTPS_PORT = 443


def _mtasts_cert_findings(
    domain: str, policies: Optional[DomainPolicies], trust_store: Optional[TrustStore],
    timeout: float,
) -> List[Finding]:
    """A finding when the MTA-STS policy endpoint's certificate is not valid for the policy host.

    RFC 8461 3.3 requires the policy be served over HTTPS with a certificate that validates for
    the policy host and chains to a trusted CA; a sender discards a policy it cannot authenticate,
    so an invalid certificate makes MTA-STS silently protect nothing. Skipped without a trust store
    (nothing to validate against) or when no policy was fetched.
    """
    mtasts_policy = policies.mtasts if policies is not None else None
    if trust_store is None or mtasts_policy is None or not mtasts_policy.policy_fetched:
        return []
    host = f"mta-sts.{domain}"
    ders, _error = transport.retrieve_certificate(
        host, _MTASTS_HTTPS_PORT, "smtp", True, sni=host, timeout=timeout
    )
    if ders:
        chain, _completed = _build_and_complete_chain(host, ders, trust_store, timeout)
        if chain.trust is TrustStatus.TRUSTED and chain.hostname_matches:
            return []  # authenticated: the policy is genuine
    # No certificate obtained, or one that does not validate for the policy host: the policy
    # cannot be authenticated, so a sender discards it (RFC 8461 3.3) and it protects nothing.
    # Failing closed here is deliberate -- the policy fetch itself completed a TLS handshake, so
    # an attacker who forged the policy and then refused this validation connection must not
    # thereby suppress the finding and pass a require-MTA-STS check.
    return [Finding(
        "MTASTS-POLICY-CERT-INVALID", Severity.HIGH,
        "MTA-STS policy certificate is not valid",
        f"The MTA-STS policy at https://{host}/ is served with a certificate that does not "
        "validate for that host (untrusted, self-signed, expired, or a name mismatch). RFC 8461 "
        "requires a trusted certificate valid for the policy host; a sender discards a policy it "
        "cannot authenticate, so MTA-STS silently protects nothing.",
        remediation=f"Serve {host} with a CA-issued certificate valid for that exact name.")]


def _probe_and_grade(
    host: str, port: int, policy: Policy, timeout: float, active: bool,
    sni: Optional[str], trust_store: Optional[TrustStore],
    profiles: Sequence[compliance.Profile] = (), retries: int = 1,
) -> EndpointResult:
    """Probe one service, grade it, and measure it against each profile, in place.

    ``retries`` is the maximum number of attempts while the service stays unreachable: a
    transient failure (a dropped SYN, a momentary timeout) then gets another try instead of
    being reported as down.
    """
    endpoint = scan_endpoint(host, port, timeout, active=active, sni=sni, trust_store=trust_store)
    attempts = 1
    while not endpoint.reachable and attempts < retries:
        attempts += 1
        endpoint = scan_endpoint(
            host, port, timeout, active=active, sni=sni, trust_store=trust_store
        )
    assessment.assess(endpoint, policy)
    # profiles run after grading, so the strength/classes they read are populated; the
    # mail-conformance profiles are domain-level and judged once per target, not here
    endpoint.compliance = [
        compliance.evaluate_profile(endpoint, profile)
        for profile in profiles if profile.kind != "mail-conformance"
    ]
    return endpoint


def scan_target(
    target: MailTarget, policy: Policy, timeout: float = DEFAULT_TIMEOUT, active: bool = False,
    sni: Optional[str] = None, trust_store: Optional[TrustStore] = None,
    profiles: Sequence[compliance.Profile] = (), retries: int = 1,
) -> MailTargetResult:
    """Resolve a target to its hosts, probe and grade every service, and read its policy."""
    hosts, mx_records, error = _resolve_hosts(target, timeout)
    endpoints: List[EndpointResult] = []
    scanned: Set[Tuple[str, int]] = set()
    for host in hosts:
        for port in target.ports:
            endpoints.append(
                _probe_and_grade(host, port, policy, timeout, active, sni, trust_store,
                                 profiles, retries))
            scanned.add((host.lower(), port))
    if target.discover_mx:
        # a domain also advertises its client services (submission/IMAP/POP3) via RFC 6186
        # SRV records; probe those too, so their TLS and DANE are graded, not just the MX.
        for host, port in _discover_srv_endpoints(target.host, timeout):
            if (host.lower(), port) not in scanned:
                # discovered hosts carry their own name, so no SNI override is applied
                endpoints.append(
                    _probe_and_grade(host, port, policy, timeout, active, None, trust_store,
                                     profiles, retries))
                scanned.add((host.lower(), port))
    policies = _evaluate_policies(target.host, timeout) if target.discover_mx else None
    findings = policy_findings.assess_policies(policies) if policies is not None else []
    if target.discover_mx:
        findings += domain_findings._fcrdns_findings(hosts, timeout)
        findings += domain_findings._dnssec_findings(target.host, mx_records, timeout)
        findings += domain_findings._mtasts_mx_findings(policies, mx_records)
        findings += _mtasts_cert_findings(target.host, policies, trust_store, timeout)
        findings += domain_findings._dmarc_external_rua_findings(target.host, policies, timeout)
        findings += domain_findings._mx_findings(mx_records)
        findings += domain_findings._mx_cname_findings(mx_records, timeout)
        findings += domain_findings._srv_findings(target.host, timeout)
        findings += domain_findings._autoconfig_findings(target.host, timeout)
        findings += domain_findings._autodiscover_findings(target.host, timeout)
        findings += domain_findings._autodiscover_srv_findings(target.host, timeout)
    result = MailTargetResult(
        target=target,
        mx_records=mx_records,
        endpoints=endpoints,
        policies=policies,
        findings=findings,
        error=error,
    )
    # mail-conformance profiles read the whole domain result (policy layer + exchangers)
    result.compliance = [
        compliance.evaluate_domain_profile(result, profile)
        for profile in profiles if profile.kind == "mail-conformance"
    ]
    return result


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
    """
    policy = Policy.load(path=config, language=language)
    trust_store = None if no_trust else load_trust_store(ca_bundle)

    def one(target: MailTarget) -> MailTargetResult:
        return scan_target(target, policy, timeout, active=active, sni=sni,
                           trust_store=trust_store, profiles=profiles, retries=retries)

    dns.configure_resolvers(dns_servers)
    try:
        if concurrency > 1 and len(targets) > 1:
            with ThreadPoolExecutor(max_workers=concurrency) as pool:
                results = list(pool.map(one, targets))
        else:
            results = [one(target) for target in targets]
    finally:
        dns.configure_resolvers(None)
    run_plugins(results, plugins)
    _run_fleet_checks(results, policy, plugins)
    return MailScanReport(results=results)


def _run_fleet_checks(
    results: Sequence[MailTargetResult], policy: Policy, plugins: Sequence[Plugin]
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

    for address, findings in run_fleet(plugins, fleet).items():
        for endpoint in by_address.get(address, ()):
            for finding in reversed(findings):
                endpoint.findings.insert(0, finding)
