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
import re
from typing import Dict, List, Optional, Sequence, Set, Tuple

from . import autoconfig, autodiscover, dns, dnssec, fcrdns, mtasts
from .i18n import Translator
from .models import DomainPolicies, Finding, MxRecord, Severity, is_ip_literal
from .remediation import finding_text, make_finding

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


def _fcrdns_findings(
    hosts: Sequence[str], timeout: float, t: Optional[Translator] = None,
) -> List[Finding]:
    """Domain-level findings from the forward-confirmed reverse DNS of each mail host.

    Receiving servers judge the reverse DNS of the address a message arrives from;
    a host that does not resolve, has no PTR, whose PTR does not resolve back, or that
    resolves only to a non-public address is a deliverability liability the SMTP session
    never shows. One finding per problem. ``t`` translates each finding's remediation.
    """
    findings: List[Finding] = []
    failed: List[str] = []
    for host in hosts:
        result = fcrdns.evaluate(host, timeout)
        if result.lookup_error is not None:
            failed.append(f"FCrDNS {host} (A/AAAA): {result.lookup_error}")
            continue
        if result.error is not None:
            findings.append(make_finding(t, "MX-NO-ADDRESS", Severity.MEDIUM, host=host))
            continue
        # An address whose reverse DNS could not be looked up is neither without a PTR nor a
        # mismatch: it is not checked, and said so (FCRDNS-LOOKUP-FAILED).
        failed += [f"FCrDNS {host} ({address.ip}): {address.lookup_error}"
                   for address in result.addresses if address.lookup_error is not None]
        no_ptr = [address.ip for address in result.addresses
                  if not address.ptr and address.lookup_error is None]
        if no_ptr:
            findings.append(make_finding(
                t, "FCRDNS-NO-PTR", Severity.LOW, host=host, addresses=", ".join(no_ptr)))
        mismatched = [
            f"{address.ip} -> {address.ptr}"
            for address in result.addresses
            if address.ptr and not address.confirmed and address.lookup_error is None
        ]
        if mismatched:
            findings.append(make_finding(
                t, "FCRDNS-MISMATCH", Severity.LOW, host=host, pairs=", ".join(mismatched)))
        unroutable = [address.ip for address in result.addresses if _unroutable(address.ip)]
        if unroutable:
            findings.append(make_finding(
                t, "MX-PRIVATE-IP", Severity.LOW, host=host, addresses=", ".join(unroutable)))
    if failed:
        findings.append(lookup_failed_finding("FCRDNS-LOOKUP-FAILED", failed, t))
    return findings


#: The findings that say a lookup got no answer: the policy records (raised again from the
#: stored policy on a reanalysis), the reverse DNS of the exchangers and the client
#: provisioning (autoconfig, Autodiscover: live lookups).
LOOKUP_FAILED_FINDINGS = ("DNS-LOOKUP-FAILED", "FCRDNS-LOOKUP-FAILED",
                          "PROVISIONING-LOOKUP-FAILED", "DOMAIN-LOOKUP-FAILED")


def merge_lookup_failed(findings: List[Finding]) -> List[Finding]:
    """``findings`` with each lookup-failed id (:data:`LOOKUP_FAILED_FINDINGS`) once, its items
    gathered in order: several checks may each report what they could not look up."""
    merged: List[Finding] = []
    first: Dict[str, Finding] = {}
    for finding in findings:
        if finding.id in LOOKUP_FAILED_FINDINGS and finding.id in first:
            # each item once, in order, with the engine's words of it beside (R20-06)
            kept = first[finding.id]
            pairs = dict(zip(kept.items, kept.items_detail))
            for item, detail in zip(finding.items, finding.items_detail):
                pairs.setdefault(item, detail)
            kept.items, kept.items_detail = list(pairs), list(pairs.values())
            continue
        if finding.id in LOOKUP_FAILED_FINDINGS:
            first[finding.id] = finding
        merged.append(finding)
    return merged


#: The tool's own fixed reasons for a lookup or a request that got no answer (``dns.py``,
#: ``webclient.py``, the TLS client), each with its catalogue key: what follows them (the
#: system's error, an rcode) is kept as it came (R5-06 of mail-BC).
_REASONS: Tuple[Tuple[re.Pattern[str], str], ...] = tuple(
    (re.compile(pattern), key) for pattern, key in (
        # What a mail server said before TLS (smtp.py, imap.py, pop3.py, managesieve.py, the
        # STARTTLS probes): the server's reply after them is kept as it came (rule 56).
        (r"unexpected (?:SMTP|IMAP|POP3|ManageSieve) greeting: (?P<rest>[^;]*)",
         "rsn.unexpected_greeting"),
        (r"(?:STARTTLS|STLS) refused: (?P<rest>[^;]*)", "rsn.starttls_refused"),
        (r"server sent data before TLS \(pipelining across (?:STARTTLS|STLS)\)", "rsn.pipelined"),
        (r"STARTTLS was accepted but no TLS handshake completed", "rsn.no_handshake"),
        (r"the server presented no certificate", "rsn.no_certificate_presented"),
        (r"malformed (?P<rest>base64|Ed25519|RSA) key", "rsn.malformed_key"),
        (r"no A/AAAA records", "rsn.no_address"),
        # Why a TLS probe got no ServerHello it could read (tls/probe.py).
        (r"too many TLS records without a ServerHello", "rsn.tls.no_server_hello"),
        (r"no answer from the server in time", "rsn.tls.no_answer"),
        (r"server closed the connection without responding", "rsn.tls.closed_silent"),
        (r"server closed the connection mid-handshake", "rsn.tls.closed_mid"),
        (r"server busy: answered 421 instead of TLS", "rsn.tls.busy"),
        (r"malformed alert: (?P<rest>[^;]*)", "rsn.tls.malformed_alert"),
        (r"too many TLS warning alerts", "rsn.tls.warning_alerts"),
        (r"unexpected TLS record type (?P<rest>\d+)", "rsn.tls.record_type"),
        (r"ServerHello larger than any server sends", "rsn.tls.hello_too_large"),
        (r"unexpected handshake message (?P<rest>\d+)", "rsn.tls.handshake_message"),
        (r"malformed ServerHello: (?P<rest>[^;]*)", "rsn.tls.malformed_hello"),
        # Why a certificate's revocation status was not learnt (scanner.py, pki/ocsp.py,
        # pki/crl.py, webclient.py).
        (r"the certificate names no http:// URL", "rsn.rev.no_http_url"),
        (r"the OCSP responder does not know the certificate", "rsn.rev.ocsp_unknown"),
        (r"an indirect CRL \(cRLIssuer\) is not followed", "rsn.rev.indirect_crl"),
        (r"the CRLs reached do not cover every revocation reason", "rsn.rev.reasons_uncovered"),
        (r"the issuer certificate is not at hand \(not sent, nor in the trust store\)",
         "rsn.rev.no_issuer"),
        (r"could not read the certificate serial", "rsn.rev.no_serial"),
        (r"could not read the certificate", "rsn.rev.unreadable_certificate"),
        (r"CRL is not an authentic, current list from the issuer", "rsn.rev.crl_not_authentic"),
        (r"OCSP responder returned an error status", "rsn.rev.ocsp_error_status"),
        (r"OCSP response signature did not verify", "rsn.rev.ocsp_signature"),
        (r"malformed OCSP response", "rsn.rev.ocsp_malformed"),
        (r"OCSP response does not cover this certificate, or is stale", "rsn.rev.ocsp_stale"),
        (r"could not build the OCSP request", "rsn.rev.ocsp_request"),
        (r"a CRL entry carries a critical extension this tool cannot process",
         "rsn.rev.crl_entry_critical"),
        (r"the CRL carries a critical extension this tool cannot process", "rsn.rev.crl_critical"),
        (r"the CRL could not be read", "rsn.rev.crl_unreadable"),
        (r"a delta CRL is not a complete list", "rsn.rev.crl_delta"),
        (r"the CRL is for another distribution point", "rsn.rev.crl_other_point"),
        (r"the CRL covers only end-entity certificates", "rsn.rev.crl_only_ee"),
        (r"the CRL covers only CA certificates", "rsn.rev.crl_only_ca"),
        (r"the CRL covers only attribute certificates", "rsn.rev.crl_only_attribute"),
        (r"the URL is not plain HTTP", "rsn.url.not_http"),
        (r"the URL has a control character, a space or a non-ASCII byte", "rsn.url.control"),
        (r"the URL has a bad host", "rsn.url.bad_host"),
        (r"the URL has a bad port", "rsn.url.bad_port"),
        (r"DNS query failed: the server answered rcode (?P<rest>\d+)", "rsn.dns_rcode"),
        (r"DNS query failed: (?P<rest>[^;)]*)", "rsn.dns_failed"),
        (r"DNS answer does not match the query", "rsn.dns_mismatch"),
        (r"malformed DNS response", "rsn.dns_malformed"),
        (r"no DNS resolver configured", "rsn.no_resolver"),
        (r"connection failed: (?P<rest>[^;)]*)", "rsn.connection_failed"),
        (r"invalid DNS name (?P<rest>'[^']*'): [^;)]*", "rsn.invalid_name"),
        (r"lookup failed: (?P<rest>[^;)]*)", "rsn.lookup_failed"),
        (r"network error: (?P<rest>[^;)]*)", "rsn.network_error"),
        (r"malformed HTTP response", "rsn.http_malformed"),
        (r"response larger than 16 MiB", "rsn.too_large"),
        (r"connection closed during the handshake", "rsn.closed_handshake"),
        (r"connection closed mid-response", "rsn.closed_response"),
        (r"timed out", "rsn.timed_out"),
        (r"server closed the connection before the certificate", "rsn.closed_before_cert"),
        (r"the server's handshake does not end", "rsn.endless_handshake"),
        (r"truncated TLS record", "rsn.truncated_record"),
        (r"server finished the handshake without a certificate", "rsn.no_certificate"),
        (r"the intermediate named by AIA did not answer", "rsn.aia_unanswered"),
        # The labels of what was asked (R6-05): the names in brackets stay as they came.
        (r"MTA-STS policy certificate \(", "rsn.lbl_mtasts_cert"),
        (r"MTA-STS policy \(HTTPS ", "rsn.lbl_mtasts_policy"),
        (r"SPF include/redirect \(TXT ", "rsn.lbl_spf_include"),
        (r"DNSSEC algorithm \(", "rsn.lbl_dnssec_algorithm"),
        (r"DMARC report authorization \(", "rsn.lbl_dmarc_report"),
    ))


#: The system's network errors a reader knows by name, each with its catalogue key: the one
#: table every report and the web read (rule 40).
SYSTEM_ERRORS: Tuple[Tuple[Tuple[str, ...], str], ...] = (
    (("private or reserved address",), "rsn.sys.private"),
    (("connection refused", "errno 111", "winerror 10061"), "rsn.sys.refused"),
    (("timed out", "timeout"), "rsn.sys.timed_out"),
    (("no route to host", "network is unreachable", "errno 113"), "rsn.sys.no_route"),
    (("cannot resolve", "name or service not known", "nodename nor servname",
      "temporary failure in name resolution", "getaddrinfo failed", "no address associated"),
     "rsn.sys.unresolved"),
    (("connection reset", "broken pipe", "connection aborted"), "rsn.sys.reset"),
)


def known_system_error(text: str) -> Optional[str]:
    """The catalogue key of a network error a reader knows by name, or ``None``."""
    lowered = text.lower()
    return next((key for needles, key in SYSTEM_ERRORS
                 if any(needle in lowered for needle in needles)), None)


def catalogued(text: str) -> bool:
    """Whether ``text`` carries one of the tool's own fixed reasons (:data:`_REASONS`)."""
    return any(pattern.search(text) for pattern, _key in _REASONS)


def reason_text(text: str, t: Optional[Translator]) -> str:
    """``text`` with the tool's own fixed reasons said in ``t``'s language (unchanged without
    a translator, or in English). A known system error after one of them is said only as
    itself, in words; an unknown one after "connection failed" as "connection error (...)"."""
    if t is None:
        return text
    for pattern, key in _REASONS:
        def say(match: re.Match[str], key: str = key) -> str:
            rest = match.groupdict().get("rest")
            known = known_system_error(rest) if rest is not None else None
            unknown_connection = key == "rsn.connection_failed" and known is None
            return (t(known) if known else t("rsn.sys.other", detail=rest) if unknown_connection
                    else t(key, rest=rest) if rest is not None else t(key))
        text = pattern.sub(say, text)
    return text


def lookup_failed_finding(
    finding_id: str, items: Sequence[str], t: Optional[Translator] = None,
) -> Finding:
    """A lookup that did not get an answer (SERVFAIL, REFUSED, a timeout), each item as
    ``what (name): error`` -- the tool's own reasons in the report's language. A failed lookup
    is never "the record does not exist": what it was for is not checked, the target reads as
    not completely scanned (exit 3), and no record is suggested for it."""
    finding = make_finding(t, finding_id, Severity.INFO,
                           items=[reason_text(item, t) for item in items])
    finding.items_detail = list(items)  # the engine's words, for --reanalyse (R20-06)
    return finding


def _dnssec_findings(
    domain: str, mx_records: List[MxRecord], timeout: float, t: Optional[Translator] = None,
) -> List[Finding]:
    """A domain-level finding when the zone is not DNSSEC-signed.

    Only checked when the domain publishes real MX records (there is an RRset to authenticate,
    and a domain that accepts mail); a null MX or a bare host has nothing to sign here.
    """
    if not any(record.exchange for record in mx_records):
        return []
    ds_digests, ds_error = dns.ds_digest_types(domain, timeout)
    has_ds = ds_error is None and bool(ds_digests)
    status = dns.domain_dnssec_status(domain, timeout)
    if status in (dnssec.INDETERMINATE, dnssec.UNSUPPORTED) or (
            status == dnssec.BOGUS and ds_error is not None):
        # The chain could not be built (a query unanswered, the root keys not matching this
        # run's anchor), the zone signs with an algorithm this validator lacks, or the DS
        # lookup itself failed: nothing can be said, and saying "broken" or "unsigned" would
        # be a claim the scan did not establish (RFC 4035 4.3, 5.2).
        reason = "unsupported" if status == dnssec.UNSUPPORTED else "unanswered"
        return [make_finding(t, "DNSSEC-UNVERIFIED", Severity.INFO,
                             reason=finding_text(t, "DNSSEC-UNVERIFIED", f"reason_{reason}"))]
    if status == dnssec.BOGUS:
        if has_ds:
            # The parent publishes a DS, but the chain does not validate: a DNSSEC-validating
            # resolver returns SERVFAIL, so the domain -- and its mail -- is unreachable for it.
            return [make_finding(t, "DNSSEC-BROKEN", Severity.HIGH)]
        return [make_finding(t, "DNSSEC-UNSIGNED", Severity.LOW)]
    findings: List[Finding] = []
    weak = dns.uses_weak_dnssec_algorithm(domain, timeout)
    if weak:
        findings.append(make_finding(t, "DNSSEC-WEAK-ALGORITHM", Severity.MEDIUM))
    elif weak is None:
        findings.append(lookup_failed_finding(
            "DOMAIN-LOOKUP-FAILED", [f"DNSSEC algorithm ({domain} DNSKEY)"], t))
    if has_ds and 1 in ds_digests and not ({2, 4} & set(ds_digests)):
        # RFC 8624 3.3: a SHA-1 DS is MUST NOT for publishing -- graver than RSASHA1's NOT
        # RECOMMENDED (DNSSEC-WEAK-ALGORITHM, medium), never merely informational.
        findings.append(make_finding(t, "DNSSEC-WEAK-DS-DIGEST", Severity.MEDIUM))
    return findings


#: The RFC 6186 cleartext-service SRV names RFC 8314 3.3 recommends against advertising.
_CLEARTEXT_SRV = ("_submission._tcp", "_imap._tcp", "_pop3._tcp")


def _srv_findings(
    domain: str, timeout: float, t: Optional[Translator] = None,
) -> List[Finding]:
    """A finding when the domain advertises cleartext-service SRV records (RFC 6186).

    RFC 8314 3.3 recommends advertising the implicit-TLS services (_submissions/_imaps/_pop3s)
    and setting the cleartext ones to "." (no service); a cleartext SRV pointing at a real host
    steers clients toward a non-implicit-TLS connection. Only fires when such a record exists,
    so a domain that publishes no mail SRV at all is silent.
    """
    advertised: List[str] = []
    failed: List[str] = []
    for service in _CLEARTEXT_SRV:
        targets, error = dns.query_srv(f"{service}.{domain}", timeout)
        if error is not None:
            failed.append(f"{service}.{domain} (SRV): {error}")
        elif any(targets):
            advertised.append(service)
    findings: List[Finding] = []
    if advertised:
        findings.append(make_finding(
            t, "SRV-CLEARTEXT-ADVERTISED", Severity.INFO, names=", ".join(advertised)))
    if failed:
        findings.append(lookup_failed_finding("DOMAIN-LOOKUP-FAILED", failed, t))
    return findings


def _autoconfig_findings(
    domain: str, timeout: float, t: Optional[Translator] = None,
) -> List[Finding]:
    """Findings about the domain's Mozilla autoconfig client-provisioning.

    Two distinct exposures: the config *served over plain HTTP* (an unauthenticated channel
    an on-path attacker can substitute to hand clients a malicious configuration -- a
    credential-theft vector that fires before the user can notice), and a config that --
    however it is delivered -- provisions clients onto a cleartext (``plain``) socket, so
    credentials travel in the clear on every connection. Each fires only on real exposure,
    so a domain without autoconfig is silent.
    """
    findings: List[Finding] = []
    unchecked: List[str] = []
    cleartext = autoconfig.cleartext_provisioning(domain, timeout)
    if cleartext:
        findings.append(make_finding(t, "AUTOCONFIG-CLEARTEXT", Severity.HIGH, domain=domain))
    elif cleartext is None:
        unchecked.append(f"autoconfig.{domain} (http)")
    unanswered: List[str] = []
    socket_types = autoconfig.advertised_socket_types(domain, timeout, unanswered)
    if socket_types is None:
        # Only the places that got no answer: one that answered "nothing here" is a fact.
        unchecked.extend([f"https://{place}" for place in unanswered] or [
            f"autoconfig.{domain}, {domain}/.well-known (https)"])
    elif "plain" in socket_types:
        findings.append(make_finding(t, "AUTOCONFIG-PLAIN-SOCKET", Severity.HIGH, domain=domain))
    if unchecked:
        findings.append(lookup_failed_finding("PROVISIONING-LOOKUP-FAILED", unchecked, t))
    return findings


def _autodiscover_findings(
    domain: str, timeout: float, t: Optional[Translator] = None,
) -> List[Finding]:
    """An informational finding when the domain answers the plain-HTTP Autodiscover leg.

    Outlook's HTTP-redirect method (``http://autodiscover.<domain>/...`` -> a redirect it
    follows) is a standard Microsoft mechanism but a forgeable one: an on-path attacker can
    answer the redirect with a server of their own and collect the credentials Outlook sends.
    Informational, since the method is widely and legitimately deployed. Only fires when the
    HTTP leg is actually live.
    """
    redirect = autodiscover.http_redirect_method(domain, timeout)
    if redirect is None:
        return [lookup_failed_finding(
            "PROVISIONING-LOOKUP-FAILED", [f"autodiscover.{domain} (http)"], t)]
    if not redirect:
        return []
    return [make_finding(t, "AUTODISCOVER-HTTP-REDIRECT", Severity.INFO, domain=domain)]


def _autodiscover_srv_findings(
    domain: str, timeout: float, t: Optional[Translator] = None,
) -> List[Finding]:
    """A finding when the _autodiscover._tcp SRV steers Outlook to a cleartext (port 80) host.

    The SRV method Outlook prefers looks up ``_autodiscover._tcp.<domain>`` and connects to the
    ``target:port`` it returns; Microsoft requires that target to serve HTTPS on port 443. An
    SRV that names port 80 advertises the credential-provisioning exchange over cleartext HTTP,
    where an on-path attacker can forge the autodiscover response and harvest what the client
    sends. Only fires when such a record exists and names a real host.
    """
    records, error = dns.query_srv_records(f"_autodiscover._tcp.{domain}", timeout)
    if error is not None:
        return [lookup_failed_finding(
            "PROVISIONING-LOOKUP-FAILED", [f"_autodiscover._tcp.{domain} (SRV): {error}"], t)]
    cleartext = sorted({target for target, port in records if target and port == 80})
    if not cleartext:
        return []
    return [make_finding(
        t, "AUTODISCOVER-SRV-CLEARTEXT", Severity.LOW, hosts=", ".join(cleartext))]


def is_null_mx(mx_records: List[MxRecord]) -> bool:
    """Whether the MX set is the null MX of RFC 7505 (one record, ``.``, preference 0): no
    mail accepted. RFC 7505 3 defines it as preference 0 AND the root; a lone ``MX 10 .`` is a
    broken record, not a statement that the domain takes no mail."""
    return (len(mx_records) == 1 and mx_records[0].exchange == ""
            and mx_records[0].preference == 0)


def _mx_findings(mx_records: List[MxRecord], t: Optional[Translator] = None) -> List[Finding]:
    """Domain-level findings from the MX records themselves: a null MX (the domain accepts no
    mail, RFC 7505) or an MX that names an IP literal instead of a host (RFC 5321 5.1)."""
    findings: List[Finding] = []
    if is_null_mx(mx_records):
        findings.append(make_finding(t, "MX-NULL", Severity.INFO))
    ip_literals = [record.exchange for record in mx_records
                   if record.exchange and is_ip_literal(record.exchange)]
    if ip_literals:
        findings.append(make_finding(
            t, "MX-IP-LITERAL", Severity.LOW, names=", ".join(ip_literals)))
    return findings


def _mx_cname_findings(
    mx_records: List[MxRecord], timeout: float, t: Optional[Translator] = None,
) -> List[Finding]:
    """A finding for each MX whose value is a CNAME alias, which RFC 2181 10.3 forbids.

    An MX (like an NS) must name a canonical host, not an alias: some senders mishandle it,
    and it breaks DANE, whose TLSA lookup is anchored on the exchanger name. Checked over DNS
    (one A query per MX host), so IP-literal and null exchanges are skipped.
    """
    aliases: List[str] = []
    failed: List[str] = []
    for record in mx_records:
        if not record.exchange or is_ip_literal(record.exchange):
            continue
        alias = dns.is_cname_alias(record.exchange, timeout)
        if alias is None:
            failed.append(f"MX alias check ({record.exchange} A)")
        elif alias:
            aliases.append(record.exchange)
    findings: List[Finding] = []
    if aliases:
        findings.append(make_finding(
            t, "MX-POINTS-TO-CNAME", Severity.LOW, names=", ".join(aliases)))
    if failed:
        findings.append(lookup_failed_finding("DOMAIN-LOOKUP-FAILED", failed, t))
    return findings


_mx_matches = mtasts.mx_matches


def _mtasts_mx_findings(
    policies: Optional[DomainPolicies], mx_records: List[MxRecord],
    t: Optional[Translator] = None,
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
    return [make_finding(t, "MTASTS-MX-MISMATCH", Severity.MEDIUM, hosts=", ".join(unlisted))]


def _report_domain(uri: str) -> Optional[str]:
    """The domain of a DMARC ``mailto:`` report URI; None for a non-mailto or one with no domain."""
    uri = uri.strip()
    if not uri.lower().startswith("mailto:"):
        return None
    _local, _, dom = uri[len("mailto:"):].partition("@")
    return dom.lower() or None


def _report_authorized(domain: str, dest: str, timeout: float) -> Optional[bool]:
    """Whether ``dest`` authorizes DMARC reports for ``domain`` (RFC 7489 7.1): True when
    ``<domain>._report._dmarc.<dest>`` publishes a DMARC record; ``None`` when the lookup got
    no answer -- neither authorized nor shown unauthorized, but not checked (said)."""
    records, error = dns.query_txt(f"{domain}._report._dmarc.{dest}", timeout)
    if error is not None:
        return None
    return any(record.lower().startswith("v=dmarc1") for record in records)


def _dmarc_external_rua_findings(
    domain: str, policies: Optional[DomainPolicies], timeout: float,
    t: Optional[Translator] = None,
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
    answers = {dest: _report_authorized(domain, dest, timeout) for dest in external}
    unauthorized = [dest for dest, answer in answers.items() if answer is False]
    failed = [f"DMARC report authorization ({domain}._report._dmarc.{dest} TXT)"
              for dest, answer in answers.items() if answer is None]
    findings: List[Finding] = []
    if failed:
        findings.append(lookup_failed_finding("DOMAIN-LOOKUP-FAILED", failed, t))
    if not unauthorized:
        return findings
    return [*findings, make_finding(
        t, "DMARC-EXTERNAL-RUA-UNAUTHORIZED", Severity.LOW,
        dests=", ".join(unauthorized), domain=domain)]
