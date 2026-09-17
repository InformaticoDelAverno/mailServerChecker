"""Domain-level findings gathered by looking up the domain in DNS (and its provisioning URLs).

The companion to :mod:`policy_findings`: that module turns an *already-parsed* policy into
findings with no I/O, while this one *performs the lookups* -- reverse DNS of each MX, the
DNSSEC delegation, the MX records themselves, the RFC 6186 SRV advertisements, the Mozilla/
Microsoft client-provisioning endpoints, the MTA-STS mx coverage, and DMARC external-report
authorization. Each is a small generator the scanner calls once per domain (behind
``discover_mx``); none touches a service's transport grade. Kept out of :mod:`scanner` so the
scanning engine stays about orchestration and per-service probing.
"""

from __future__ import annotations

import ipaddress
from typing import List, Optional, Sequence, Set

from . import autoconfig, autodiscover, dns, fcrdns
from .models import DomainPolicies, Finding, MxRecord, Severity, is_ip_literal

#: The genuinely internal address ranges an MX must never resolve to: RFC 1918 private
#: space, loopback, link-local and IPv6 unique-local. Documentation ranges (192.0.2.0/24,
#: 2001:db8::/32) are deliberately excluded -- they are placeholders, not a misconfiguration.
_INTERNAL_NETS = tuple(ipaddress.ip_network(cidr) for cidr in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16",
    "::1/128", "fc00::/7", "fe80::/10",
))


def _unroutable(ip: str) -> bool:
    """Whether ``ip`` is a genuinely internal address (RFC 1918, loopback, link-local or
    IPv6 unique-local) that no external sender can reach. An unparseable address, or a mere
    documentation placeholder, is treated as routable (not this function's concern)."""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(address.version == net.version and address in net for net in _INTERNAL_NETS)


def _fcrdns_findings(hosts: Sequence[str], timeout: float) -> List[Finding]:
    """Domain-level findings from the forward-confirmed reverse DNS of each mail host.

    Receiving servers judge the reverse DNS of the address a message arrives from;
    a host that does not resolve, has no PTR, whose PTR does not resolve back, or that
    resolves only to a non-public address is a deliverability liability the SMTP session
    never shows. One finding per problem.
    """
    findings: List[Finding] = []
    for host in hosts:
        result = fcrdns.evaluate(host, timeout)
        if result.error is not None:
            findings.append(Finding(
                "MX-NO-ADDRESS", Severity.MEDIUM, f"Mail exchanger {host} does not resolve",
                f"The MX host {host} has no A or AAAA record, so mail cannot be delivered to it."))
            continue
        no_ptr = [address.ip for address in result.addresses if not address.ptr]
        if no_ptr:
            findings.append(Finding(
                "FCRDNS-NO-PTR", Severity.LOW, f"No reverse DNS for {host}",
                f"The address(es) {', '.join(no_ptr)} of mail exchanger {host} have no PTR "
                "record. Many receivers reject or greylist mail from a host without reverse DNS."))
        mismatched = [
            f"{address.ip} -> {address.ptr}"
            for address in result.addresses
            if address.ptr and not address.confirmed
        ]
        if mismatched:
            findings.append(Finding(
                "FCRDNS-MISMATCH", Severity.LOW, f"Reverse DNS not forward-confirmed for {host}",
                f"The reverse DNS of {', '.join(mismatched)} does not resolve back to the address, "
                "so it is not forward-confirmed (FCrDNS); receivers that require it treat the host "
                "as unverified."))
        unroutable = [address.ip for address in result.addresses if _unroutable(address.ip)]
        if unroutable:
            findings.append(Finding(
                "MX-PRIVATE-IP", Severity.LOW,
                f"Mail exchanger {host} resolves to a non-public address",
                f"The address(es) {', '.join(unroutable)} of mail exchanger {host} are private, "
                "loopback, link-local or otherwise not routable on the public internet, so "
                "external senders cannot deliver to it -- unless this is an internal-only domain.",
                remediation="Point the MX at a publicly routable address, or remove it if the "
                "domain receives no external mail."))
    return findings


def _dnssec_findings(domain: str, mx_records: List[MxRecord], timeout: float) -> List[Finding]:
    """A domain-level finding when the zone is not DNSSEC-signed.

    Only checked when the domain publishes real MX records (there is an RRset to authenticate,
    and a domain that accepts mail); a null MX or a bare host has nothing to sign here.
    """
    if not any(record.exchange for record in mx_records):
        return []
    ds_digests, ds_error = dns.ds_digest_types(domain, timeout)
    has_ds = ds_error is None and bool(ds_digests)
    if not dns.check_domain_dnssec(domain, timeout):
        if has_ds:
            # The parent publishes a DS, but the chain does not validate: a DNSSEC-validating
            # resolver returns SERVFAIL, so the domain -- and its mail -- is unreachable for it.
            return [Finding(
                "DNSSEC-BROKEN", Severity.HIGH, "DNSSEC is broken (bogus chain)",
                "The parent zone publishes a DS record for the domain, but its DNSSEC chain does "
                "not validate (a missing or mismatched DNSKEY, or an expired signature). Every "
                "DNSSEC-validating resolver answers SERVFAIL, so the domain does not resolve for "
                "them at all and mail cannot be delivered.",
                remediation="Fix the DNSSEC chain (re-sign the zone and reconcile the DS with the "
                "current DNSKEY), or remove the DS from the parent to go insecure cleanly.")]
        return [Finding(
            "DNSSEC-UNSIGNED", Severity.LOW, "Domain is not DNSSEC-signed",
            "The domain's zone is not DNSSEC-signed, so its SPF, DKIM, DMARC and MTA-STS records "
            "can be forged by an on-path attacker, and DANE cannot be used to require "
            "authenticated TLS to the mail exchangers.",
            remediation="Sign the zone with DNSSEC.")]
    findings: List[Finding] = []
    if dns.uses_weak_dnssec_algorithm(domain, timeout):
        findings.append(Finding(
            "DNSSEC-WEAK-ALGORITHM", Severity.MEDIUM, "DNSSEC signs with weak crypto",
            "The zone is DNSSEC-signed but with weak crypto -- a deprecated algorithm (RSASHA1, "
            "RSAMD5 or DSA; RFC 8624) or an RSA key shorter than 2048 bits -- so its DNSSEC, and "
            "the DANE it underpins, is only as strong as SHA-1/MD5/DSA or a factorable key.",
            remediation="Re-sign the zone with a modern algorithm (RSASHA256/512 or ECDSA/EdDSA) "
            "and a 2048-bit-or-stronger RSA key."))
    if has_ds and 1 in ds_digests and not ({2, 4} & set(ds_digests)):
        findings.append(Finding(
            "DNSSEC-WEAK-DS-DIGEST", Severity.INFO, "DS record uses only a SHA-1 digest",
            "The parent's DS record for the domain uses only the SHA-1 digest (type 1) and no "
            "SHA-256 (type 2); RFC 8624 deprecates SHA-1 for DS, so a validator that drops SHA-1 "
            "could no longer authenticate the delegation.",
            remediation="Publish a SHA-256 DS record (digest type 2) in the parent zone."))
    return findings


#: The RFC 6186 cleartext-service SRV names RFC 8314 3.3 recommends against advertising.
_CLEARTEXT_SRV = ("_submission._tcp", "_imap._tcp", "_pop3._tcp")


def _srv_findings(domain: str, timeout: float) -> List[Finding]:
    """A finding when the domain advertises cleartext-service SRV records (RFC 6186).

    RFC 8314 3.3 recommends advertising the implicit-TLS services (_submissions/_imaps/_pop3s)
    and setting the cleartext ones to "." (no service); a cleartext SRV pointing at a real host
    steers clients toward a non-implicit-TLS connection. Only fires when such a record exists,
    so a domain that publishes no mail SRV at all is silent.
    """
    advertised = [
        service for service in _CLEARTEXT_SRV
        if any(dns.query_srv(f"{service}.{domain}", timeout)[0])
    ]
    if not advertised:
        return []
    return [Finding(
        "SRV-CLEARTEXT-ADVERTISED", Severity.INFO, "Cleartext-service SRV records advertised",
        f"The domain advertises the cleartext-service SRV record(s) {', '.join(advertised)}; "
        "RFC 8314 recommends advertising the implicit-TLS services (_submissions, _imaps, "
        "_pop3s) instead and setting the cleartext ones to '.'.",
        remediation="Advertise the implicit-TLS SRV services and point the cleartext ones at '.'.")]


def _autoconfig_findings(domain: str, timeout: float) -> List[Finding]:
    """Findings about the domain's Mozilla autoconfig client-provisioning.

    Two distinct exposures: the config *served over plain HTTP* (an unauthenticated channel
    an on-path attacker can substitute to hand clients a malicious configuration -- a
    credential-theft vector that fires before the user can notice), and a config that --
    however it is delivered -- provisions clients onto a cleartext (``plain``) socket, so
    credentials travel in the clear on every connection. Each fires only on real exposure,
    so a domain without autoconfig is silent.
    """
    findings: List[Finding] = []
    if autoconfig.cleartext_provisioning(domain, timeout):
        findings.append(Finding(
            "AUTOCONFIG-CLEARTEXT", Severity.HIGH, "Client autoconfig served over plain HTTP",
            f"autoconfig.{domain} serves a Mozilla autoconfig document over unauthenticated HTTP; "
            "an on-path attacker can substitute a configuration that points mail clients at "
            "attacker-controlled servers or downgrades them to cleartext authentication, "
            "harvesting credentials before the user notices.",
            remediation="Serve autoconfig only over HTTPS with a valid certificate and stop "
            "answering the config path over plain HTTP."))
    if "plain" in autoconfig.advertised_socket_types(domain, timeout):
        findings.append(Finding(
            "AUTOCONFIG-PLAIN-SOCKET", Severity.HIGH,
            "Autoconfig provisions a cleartext connection",
            f"The Mozilla autoconfig for {domain} advertises a 'plain' socketType, provisioning "
            "mail clients to connect with no encryption at all; credentials and mail travel in "
            "the clear on every connection, regardless of how the config document was delivered.",
            remediation="Advertise only SSL (implicit TLS) or STARTTLS socket types in the "
            "autoconfig document; never 'plain'."))
    return findings


def _autodiscover_findings(domain: str, timeout: float) -> List[Finding]:
    """An informational finding when the domain answers the plain-HTTP Autodiscover leg.

    Outlook's HTTP-redirect method (``http://autodiscover.<domain>/...`` -> a redirect it
    follows) is a standard Microsoft mechanism but a forgeable one: an on-path attacker can
    answer the redirect with a server of their own and collect the credentials Outlook sends.
    Informational, since the method is widely and legitimately deployed. Only fires when the
    HTTP leg is actually live.
    """
    if not autodiscover.http_redirect_method(domain, timeout):
        return []
    return [Finding(
        "AUTODISCOVER-HTTP-REDIRECT", Severity.INFO, "Autodiscover reachable over plain HTTP",
        f"autodiscover.{domain} answers the plain-HTTP Autodiscover leg with a redirect; Outlook "
        "follows it, so an on-path attacker can forge the redirect to an attacker-controlled "
        "server and harvest the credentials the client then sends. The redirect method is a "
        "standard Microsoft mechanism, hence informational, but it is forgeable.",
        remediation="Prefer the HTTPS Autodiscover endpoint or the _autodiscover._tcp SRV method "
        "and avoid relying on the plain-HTTP redirect.")]


def _autodiscover_srv_findings(domain: str, timeout: float) -> List[Finding]:
    """A finding when the _autodiscover._tcp SRV steers Outlook to a cleartext (port 80) host.

    The SRV method Outlook prefers looks up ``_autodiscover._tcp.<domain>`` and connects to the
    ``target:port`` it returns; Microsoft requires that target to serve HTTPS on port 443. An
    SRV that names port 80 advertises the credential-provisioning exchange over cleartext HTTP,
    where an on-path attacker can forge the autodiscover response and harvest what the client
    sends. Only fires when such a record exists and names a real host.
    """
    records, _error = dns.query_srv_records(f"_autodiscover._tcp.{domain}", timeout)
    cleartext = sorted({target for target, port in records if target and port == 80})
    if not cleartext:
        return []
    return [Finding(
        "AUTODISCOVER-SRV-CLEARTEXT", Severity.LOW, "Autodiscover SRV points to a cleartext port",
        f"The _autodiscover._tcp SRV record steers Outlook to {', '.join(cleartext)} on port 80 "
        "(cleartext HTTP); an on-path attacker can substitute the autodiscover response and "
        "harvest the credentials the client then sends. Microsoft requires the SRV to name an "
        "HTTPS host on port 443.",
        remediation="Point the _autodiscover._tcp SRV at an HTTPS host on port 443.")]


def _mx_findings(mx_records: List[MxRecord]) -> List[Finding]:
    """Domain-level findings from the MX records themselves: a null MX (the domain accepts no
    mail, RFC 7505) or an MX that names an IP literal instead of a host (RFC 5321 5.1)."""
    findings: List[Finding] = []
    if len(mx_records) == 1 and mx_records[0].exchange == "":
        findings.append(Finding(
            "MX-NULL", Severity.INFO, "Domain publishes a null MX (accepts no mail)",
            "The domain publishes a single null MX (MX 0 .), which under RFC 7505 declares that it "
            "accepts no mail, so no mail exchanger was probed. A non-receiving domain should still "
            "lock its name against spoofing with SPF -all and DMARC p=reject.",
            remediation="If the domain should receive mail, publish real MX records; otherwise "
            "keep the null MX and make sure SPF is -all and DMARC is p=reject."))
    ip_literals = [record.exchange for record in mx_records
                   if record.exchange and is_ip_literal(record.exchange)]
    if ip_literals:
        findings.append(Finding(
            "MX-IP-LITERAL", Severity.LOW, "MX record points to an IP address",
            f"The MX record(s) {', '.join(ip_literals)} name an IP address, but an MX must name a "
            "host (RFC 5321 5.1); some senders reject an IP-literal MX.",
            remediation="Point each MX record at a hostname, not an IP address."))
    return findings


def _mx_cname_findings(mx_records: List[MxRecord], timeout: float) -> List[Finding]:
    """A finding for each MX whose value is a CNAME alias, which RFC 2181 10.3 forbids.

    An MX (like an NS) must name a canonical host, not an alias: some senders mishandle it,
    and it breaks DANE, whose TLSA lookup is anchored on the exchanger name. Checked over DNS
    (one A query per MX host), so IP-literal and null exchanges are skipped.
    """
    aliases = [
        record.exchange for record in mx_records
        if record.exchange and not is_ip_literal(record.exchange)
        and dns.is_cname_alias(record.exchange, timeout)
    ]
    if not aliases:
        return []
    return [Finding(
        "MX-POINTS-TO-CNAME", Severity.LOW, "MX record points to a CNAME alias",
        f"The MX record(s) {', '.join(aliases)} resolve through a CNAME, but RFC 2181 10.3 says "
        "an MX must name a canonical host, not an alias; some senders mishandle it, and it breaks "
        "DANE, whose TLSA record is anchored on the exchanger's own name.",
        remediation="Point each MX record directly at the mail host's own name, not at a CNAME.")]


def _mx_matches(host: str, patterns: Sequence[str]) -> bool:
    """Whether an MX host matches an MTA-STS mx pattern: exact, or one leading ``*.`` label
    (RFC 8461 4.1 -- the wildcard stands for exactly one DNS label)."""
    name = host.rstrip(".").lower()
    for pattern in patterns:
        candidate = pattern.rstrip(".").lower()
        if candidate.startswith("*."):
            suffix = candidate[1:]  # keeps the leading dot, e.g. ".example.com"
            if name.endswith(suffix):
                label = name[: -len(suffix)]
                if label and "." not in label:
                    return True
        elif name == candidate:
            return True
    return False


def _mtasts_mx_findings(
    policies: Optional[DomainPolicies], mx_records: List[MxRecord]
) -> List[Finding]:
    """A finding when a real MX host is not covered by the enforced MTA-STS mx set, so a sender
    that enforces MTA-STS would refuse to deliver to it -- a self-inflicted denial of service."""
    mtasts = policies.mtasts if policies is not None else None
    if mtasts is None or not mtasts.policy_fetched or mtasts.mode != "enforce" or not mtasts.mx:
        return []
    unlisted = [record.exchange for record in mx_records
                if record.exchange and not _mx_matches(record.exchange, mtasts.mx)]
    if not unlisted:
        return []
    return [Finding(
        "MTASTS-MX-MISMATCH", Severity.MEDIUM, "MX host not covered by the MTA-STS policy",
        f"The MX host(s) {', '.join(unlisted)} are not in the enforced MTA-STS policy's mx set, "
        "so a sender that enforces MTA-STS refuses to deliver to them.",
        remediation="List every MX host in the MTA-STS policy's mx set.")]


def _report_domain(uri: str) -> Optional[str]:
    """The domain of a DMARC ``mailto:`` report URI; None for a non-mailto or one with no domain."""
    uri = uri.strip()
    if not uri.lower().startswith("mailto:"):
        return None
    _local, _, dom = uri[len("mailto:"):].partition("@")
    return dom.lower() or None


def _report_authorized(domain: str, dest: str, timeout: float) -> bool:
    """Whether ``dest`` authorizes DMARC reports for ``domain`` (RFC 7489 7.1).

    True when ``<domain>._report._dmarc.<dest>`` publishes a DMARC record -- and, to avoid a
    false positive, also when the lookup cannot be resolved at all.
    """
    records, error = dns.query_txt(f"{domain}._report._dmarc.{dest}", timeout)
    if error is not None:
        return True
    return any(record.lower().startswith("v=dmarc1") for record in records)


def _dmarc_external_rua_findings(
    domain: str, policies: Optional[DomainPolicies], timeout: float
) -> List[Finding]:
    """A finding when a DMARC report destination on another domain has not authorized reports.

    RFC 7489 7.1: when an rua destination's domain differs from the DMARC domain (and is not in a
    parent/subdomain relationship with it), that domain must publish ``<domain>._report._dmarc.
    <dest>`` as a DMARC record, or a compliant reporter will not send reports there -- so DMARC
    reporting silently fails. A public-suffix list is out of scope (stdlib only), so same-org is
    approximated by the domain relationship.
    """
    dmarc = policies.dmarc if policies is not None else None
    if dmarc is None or not dmarc.present:
        return []
    external: List[str] = []
    seen: Set[str] = set()
    for uri in dmarc.rua:
        dest = _report_domain(uri)
        if (dest is None or dest == domain or dest.endswith(f".{domain}")
                or domain.endswith(f".{dest}") or dest in seen):
            continue
        seen.add(dest)
        external.append(dest)
    unauthorized = [dest for dest in external if not _report_authorized(domain, dest, timeout)]
    if not unauthorized:
        return []
    return [Finding(
        "DMARC-EXTERNAL-RUA-UNAUTHORIZED", Severity.LOW,
        "DMARC report destination has not authorized reports",
        f"The DMARC rua destination(s) {', '.join(unauthorized)} are on another domain that has "
        f"not published the RFC 7489 authorization record ({domain}._report._dmarc.<dest>), so a "
        "compliant reporter will not send aggregate reports there and the domain silently gets "
        "none.",
        remediation=f"Have each external report domain publish '{domain}._report._dmarc.<dest>' as "
        "a TXT record containing 'v=DMARC1'.")]
