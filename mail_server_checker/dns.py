"""A minimal DNS client for the mail-security controls that live in DNS.

Mail routing and most of a domain's mail-security posture are published in DNS,
not in the SMTP session: the **MX** records that name a domain's mail exchangers
(RFC 5321), the **TXT** records that carry SPF, DKIM, DMARC, MTA-STS and TLS-RPT
policy, and the **TLSA** records that pin a mail host's certificate for DANE
(RFC 6698, RFC 7672 for SMTP). ``getaddrinfo`` cannot reach any of these, so this
builds each DNS query by hand, sends it to the system resolver over UDP, and
parses the records out of the answer. For DANE it then checks a presented chain
against the TLSA records across every usage, selector and matching type, and
authenticates the pin with DNSSEC to the IANA root key (an unsigned TLSA pin is
spoofable, so a match against one cannot be trusted).

Zero dependencies, like the rest of the tool; a bare-IP target has no domain and
is not queried.
"""

from __future__ import annotations

import hashlib
import os
import socket
import struct
import time
from typing import Iterator, List, Optional, Sequence, Tuple

from . import dnssec, resolver
from .models import CaaInfo, CaaRecord, DaneInfo, MxRecord, TlsaRecord, is_ip_literal
from .pki.certificates import CertificateError, spki_der, verify_chain_signatures
from .tls.probe import DEFAULT_TIMEOUT

_TYPE_A = 1
_TYPE_PTR = 12
_TYPE_CNAME = 5
_TYPE_MX = 15
_TYPE_TXT = 16
_TYPE_AAAA = 28
_TYPE_SRV = 33
_TYPE_DS = 43
_TYPE_DNSKEY = 48
_TYPE_TLSA = 52
_TYPE_CAA = 257
_CLASS_IN = 1
#: DNSSEC algorithms RFC 8624 deprecates or forbids for signing: RSAMD5(1), DSA(3),
#: RSASHA1(5), DSA-NSEC3-SHA1(6), RSASHA1-NSEC3-SHA1(7) -- SHA-1/MD5/DSA-based.
_WEAK_DNSSEC_ALGORITHMS = frozenset({1, 3, 5, 6, 7})
#: RSA-based DNSSEC algorithms (their DNSKEY carries an RSA key whose size can be judged).
_RSA_DNSSEC_ALGORITHMS = frozenset({1, 5, 7, 8, 10})
_RECURSION_DESIRED = 0x0100


def _nameserver() -> Optional[str]:
    """The first ``nameserver`` in /etc/resolv.conf, or None if there is none."""
    try:
        with open("/etc/resolv.conf") as conf:
            for line in conf:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    return parts[1]
    except OSError:
        return None
    return None


#: A caller-supplied override for the resolver every recursive query uses, or None to fall
#: back to the system resolver. Process-global on purpose: it is the one place the whole DNS
#: layer (every ``query_*`` and the DNSSEC fallback) funnels through, so ``--dns-server`` need
#: not be threaded through the scores of call sites the mail-security controls spread across.
#: The scanner sets it for the duration of one scan and clears it afterwards.
_CONFIGURED_SERVERS: Optional[List[str]] = None


def configure_resolvers(servers: Optional[Sequence[str]]) -> None:
    """Set the resolver override every recursive DNS query uses; ``None`` (or empty) restores
    the system resolver. See ``_CONFIGURED_SERVERS``."""
    global _CONFIGURED_SERVERS
    _CONFIGURED_SERVERS = list(servers) if servers else None


def _resolvers() -> List[str]:
    """The resolvers to query, in order: the configured override, else the system resolver."""
    if _CONFIGURED_SERVERS is not None:
        return _CONFIGURED_SERVERS
    server = _nameserver()
    return [server] if server is not None else []


def _primary_resolver() -> Optional[str]:
    """The first resolver to try, or None when none is configured (for the DNSSEC fallback)."""
    resolvers = _resolvers()
    return resolvers[0] if resolvers else None


def _encode_name(name: str) -> bytes:
    """A DNS name as length-prefixed labels ending in a zero byte."""
    encoded = bytearray()
    for label in name.rstrip(".").split("."):
        octets = label.encode("ascii")
        encoded.append(len(octets))
        encoded += octets
    encoded.append(0)
    return bytes(encoded)


def build_query(name: str, query_id: bytes, record_type: int = _TYPE_MX) -> bytes:
    """A DNS query for ``name``'s ``record_type`` records (recursion desired)."""
    header = query_id + struct.pack(">HHHHH", _RECURSION_DESIRED, 1, 0, 0, 0)
    question = _encode_name(name) + struct.pack(">HH", record_type, _CLASS_IN)
    return header + question


def _skip_name(data: bytes, offset: int) -> int:
    """The offset just past a DNS name, following the one compression pointer that ends it."""
    while True:
        length = data[offset]
        if length & 0xC0 == 0xC0:  # a pointer is two bytes and terminates the name
            return offset + 2
        offset += 1
        if length == 0:
            return offset
        offset += length


def _read_name(response: bytes, offset: int) -> str:
    """A dotted name at ``offset``, following compression pointers (RFC 1035 4.1.4).

    Unlike :func:`_skip_name`, this reads the labels, and unlike the uncompressed
    decoder it follows the 0xC0 pointers back into the message -- which MX and
    CNAME RDATA use for the target name. A bounded iteration count defends against
    a pointer loop in a hostile answer.
    """
    labels: List[str] = []
    guard = 0
    while True:
        guard += 1
        if guard > 128:  # a malformed answer must not spin forever
            break
        length = response[offset]
        if length == 0:
            break
        if length & 0xC0 == 0xC0:  # compression pointer: jump and keep reading
            offset = ((length & 0x3F) << 8) | response[offset + 1]
            continue
        labels.append(response[offset + 1 : offset + 1 + length].decode("latin1"))
        offset += 1 + length
    return ".".join(labels)


def _iter_answers(response: bytes) -> Iterator[Tuple[int, int, int]]:
    """Yield ``(type, rdata_offset, rdlength)`` for every answer RR, with absolute offsets.

    Absolute offsets (rather than a copy of the RDATA) are what let a name inside
    an MX or CNAME record follow a compression pointer back into the message.
    """
    _query_id, _flags, question_count, answer_count = struct.unpack(">HHHH", response[:8])
    offset = 12
    for _ in range(question_count):
        offset = _skip_name(response, offset) + 4  # name + qtype + qclass
    for _ in range(answer_count):
        offset = _skip_name(response, offset)
        answer_type, _class, _ttl, rdlength = struct.unpack(">HHIH", response[offset : offset + 10])
        offset += 10
        yield answer_type, offset, rdlength
        offset += rdlength


def _answer_rdata(response: bytes, record_type: int) -> List[bytes]:
    """The RDATA of every answer of ``record_type`` in a DNS response."""
    return [
        response[rdata_offset : rdata_offset + rdlength]
        for answer_type, rdata_offset, rdlength in _iter_answers(response)
        if answer_type == record_type
    ]


def parse_mx(response: bytes) -> List[MxRecord]:
    """The MX records in a DNS response, sorted by preference (RFC 5321 5.1).

    A single record ``(0, "")`` -- a null MX (RFC 7505) -- means the domain
    accepts no mail; callers read the empty exchange as that signal.
    """
    records: List[MxRecord] = []
    for answer_type, rdata_offset, rdlength in _iter_answers(response):
        if answer_type != _TYPE_MX or rdlength < 3:
            continue
        preference = int.from_bytes(response[rdata_offset : rdata_offset + 2], "big")
        exchange = _read_name(response, rdata_offset + 2)
        records.append(MxRecord(preference=preference, exchange=exchange))
    records.sort(key=lambda record: (record.preference, record.exchange))
    return records


def _parse_txt_rdata(rdata: bytes) -> str:
    """A TXT record's RDATA: one or more ``<length><bytes>`` character-strings.

    RFC 1035 3.3.14 splits a long value into 255-byte chunks; SPF, DMARC, MTA-STS
    and TLS-RPT all read the concatenation of the chunks as one string.
    """
    parts: List[bytes] = []
    index = 0
    while index < len(rdata):
        length = rdata[index]
        parts.append(rdata[index + 1 : index + 1 + length])
        index += 1 + length
    return b"".join(parts).decode("latin1")


def parse_txt(response: bytes) -> List[str]:
    """The TXT record strings in a DNS response, skipping any other record types."""
    return [_parse_txt_rdata(rdata) for rdata in _answer_rdata(response, _TYPE_TXT)]


def parse_cname(response: bytes) -> Optional[str]:
    """The first CNAME target in a DNS response, or None if there is none."""
    for answer_type, rdata_offset, _rdlength in _iter_answers(response):
        if answer_type == _TYPE_CNAME:
            return _read_name(response, rdata_offset)
    return None


def parse_a(response: bytes) -> List[str]:
    """The IPv4 addresses (A records) in a DNS response, as dotted-quad strings."""
    return [
        socket.inet_ntop(socket.AF_INET, rdata)
        for rdata in _answer_rdata(response, _TYPE_A)
        if len(rdata) == 4
    ]


def parse_aaaa(response: bytes) -> List[str]:
    """The IPv6 addresses (AAAA records) in a DNS response, in compressed form."""
    return [
        socket.inet_ntop(socket.AF_INET6, rdata)
        for rdata in _answer_rdata(response, _TYPE_AAAA)
        if len(rdata) == 16
    ]


def parse_ptr(response: bytes) -> List[str]:
    """The names a PTR (reverse) lookup points to, skipping any other record types."""
    return [
        _read_name(response, rdata_offset)
        for answer_type, rdata_offset, _rdlength in _iter_answers(response)
        if answer_type == _TYPE_PTR
    ]


def parse_srv_records(response: bytes) -> List[Tuple[str, int]]:
    """The ``(target, port)`` of each SRV record (RFC 2782: priority, weight, port, then the
    target). A root target (``.``) reads back as an empty name, the RFC 2782/6186 "no service"
    marker; the port sits two octets before the target."""
    return [
        (_read_name(response, rdata_offset + 6),
         struct.unpack_from(">H", response, rdata_offset + 4)[0])
        for answer_type, rdata_offset, rdlength in _iter_answers(response)
        if answer_type == _TYPE_SRV and rdlength >= 7
    ]


def parse_srv(response: bytes) -> List[str]:
    """The SRV target names in a DNS response; a root target (``.``) reads back empty."""
    return [target for target, _port in parse_srv_records(response)]


def _reverse_name(ip: str) -> Optional[str]:
    """The reverse-DNS name for an IP: ``in-addr.arpa`` (v4) or ``ip6.arpa`` (v6).

    Built from the address in its packed, canonical form, so an oddly written but
    valid literal reverses correctly; None when ``ip`` is not an IP address.
    """
    try:
        packed = socket.inet_pton(socket.AF_INET, ip)
    except OSError:
        try:
            packed = socket.inet_pton(socket.AF_INET6, ip)
        except OSError:
            return None
        nibbles = "".join(f"{byte:02x}" for byte in packed)
        return ".".join(reversed(nibbles)) + ".ip6.arpa"
    return ".".join(str(octet) for octet in reversed(packed)) + ".in-addr.arpa"


def _parse_tlsa_rdata(rdata: bytes) -> Optional[TlsaRecord]:
    """A TLSA resource record's RDATA: usage, selector, matching type, data (RFC 6698 2.1)."""
    if len(rdata) < 3:
        return None
    return TlsaRecord(usage=rdata[0], selector=rdata[1], matching=rdata[2], data=rdata[3:])


def parse_tlsa(response: bytes) -> List[TlsaRecord]:
    """The TLSA records in a DNS response, skipping any other record types."""
    records = [_parse_tlsa_rdata(rdata) for rdata in _answer_rdata(response, _TYPE_TLSA)]
    return [record for record in records if record is not None]


def _parse_caa_rdata(rdata: bytes) -> Optional[CaaRecord]:
    """A CAA resource record's RDATA: flags, a tag, and its value (RFC 8659 4.1)."""
    if len(rdata) < 2:
        return None
    tag_length = rdata[1]
    tag = rdata[2 : 2 + tag_length].decode("latin1")
    value = rdata[2 + tag_length :].decode("latin1")
    return CaaRecord(flags=rdata[0], tag=tag, value=value)


def parse_caa(response: bytes) -> List[CaaRecord]:
    """The CAA records in a DNS response, skipping any other record types."""
    records = [_parse_caa_rdata(rdata) for rdata in _answer_rdata(response, _TYPE_CAA)]
    return [record for record in records if record is not None]


def parse_ds_digest_types(response: bytes) -> List[int]:
    """The digest types of the DS records in a response (RFC 4034 5.1): the 4th RDATA byte of
    each (key tag, algorithm, digest type, digest). SHA-1 is 1, SHA-256 is 2, SHA-384 is 4."""
    return [rdata[3] for rdata in _answer_rdata(response, _TYPE_DS) if len(rdata) >= 4]


def ds_digest_types(
    name: str, timeout: float = DEFAULT_TIMEOUT
) -> Tuple[List[int], Optional[str]]:
    """The DS digest types published for ``name`` in its parent zone, or an error. An empty
    list with no error means the parent delegates ``name`` without a DS -- it is not signed."""
    response, error = _send_query(name, _TYPE_DS, timeout)
    if error is not None:
        return [], error
    assert response is not None
    try:
        return parse_ds_digest_types(response), None
    except (IndexError, struct.error):
        return [], "malformed DNS response"


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    """Read exactly ``count`` bytes from a stream socket, or raise ``OSError`` on a short read."""
    buffer = b""
    while len(buffer) < count:
        chunk = sock.recv(count - len(buffer))
        if not chunk:
            raise OSError("connection closed mid-response")
        buffer += chunk
    return buffer


def _send_query_tcp(
    server: str, query: bytes, timeout: float
) -> Tuple[Optional[bytes], Optional[str]]:
    """Re-send a query over TCP (a 2-byte length prefix each way) for the full, untruncated
    answer (RFC 1035 4.2.2)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((server, 53))
        sock.sendall(struct.pack(">H", len(query)) + query)
        length = struct.unpack(">H", _recv_exact(sock, 2))[0]
        return _recv_exact(sock, length), None
    except OSError as exc:
        return None, f"DNS query failed: {exc}"
    finally:
        sock.close()


def _query_one(
    server: str, query: bytes, timeout: float
) -> Tuple[Optional[bytes], Optional[str]]:
    """Send one query to one resolver over UDP (retrying over TCP if the answer is truncated)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.connect((server, 53))
        sock.send(query)
        response = sock.recv(2048)
    except OSError as exc:
        return None, f"DNS query failed: {exc}"
    finally:
        sock.close()
    # A truncated UDP answer (the TC bit) is retried over TCP, so a large RRset -- e.g. a DNSKEY
    # set a resolver caps at 512 bytes without EDNS -- is parsed in full rather than short. Parsing
    # a truncated DNSKEY set would raise and make uses_weak_dnssec_algorithm fail *open* (report a
    # weak-algorithm zone as fine); the full answer is needed to judge it.
    if len(response) >= 3 and response[2] & 0x02:
        return _send_query_tcp(server, query, timeout)
    return response, None


def _send_query(
    name: str, record_type: int, timeout: float
) -> Tuple[Optional[bytes], Optional[str]]:
    """Send one DNS query and return the raw response, trying each configured resolver (the
    ``--dns-server`` override, else the system one) until one answers."""
    servers = _resolvers()
    if not servers:
        return None, "no DNS resolver configured"
    query = build_query(name, os.urandom(2), record_type)
    error: Optional[str] = None
    for server in servers:
        response, error = _query_one(server, query, timeout)
        if response is not None:
            return response, None
    return None, error


def query_mx(
    domain: str, timeout: float = DEFAULT_TIMEOUT
) -> Tuple[List[MxRecord], Optional[str]]:
    """The MX records for ``domain`` from the system resolver, sorted, or an error."""
    response, error = _send_query(domain, _TYPE_MX, timeout)
    if error is not None:
        return [], error
    assert response is not None
    try:
        return parse_mx(response), None
    except (IndexError, struct.error, UnicodeDecodeError):
        return [], "malformed DNS response"


def query_txt(
    name: str, timeout: float = DEFAULT_TIMEOUT
) -> Tuple[List[str], Optional[str]]:
    """The TXT record strings for ``name`` from the system resolver, or an error."""
    response, error = _send_query(name, _TYPE_TXT, timeout)
    if error is not None:
        return [], error
    assert response is not None
    try:
        return parse_txt(response), None
    except (IndexError, struct.error):
        return [], "malformed DNS response"


def query_tlsa(
    name: str, timeout: float = DEFAULT_TIMEOUT
) -> Tuple[List[TlsaRecord], Optional[str]]:
    """The TLSA (DANE) records for ``name`` from the system resolver, or an error."""
    response, error = _send_query(name, _TYPE_TLSA, timeout)
    if error is not None:
        return [], error
    assert response is not None
    try:
        return parse_tlsa(response), None
    except (IndexError, struct.error):
        return [], "malformed DNS response"


def query_caa(
    name: str, timeout: float = DEFAULT_TIMEOUT
) -> Tuple[List[CaaRecord], Optional[str]]:
    """The CAA records for ``name`` from the system resolver, or an error."""
    response, error = _send_query(name, _TYPE_CAA, timeout)
    if error is not None:
        return [], error
    assert response is not None
    try:
        return parse_caa(response), None
    except (IndexError, struct.error, UnicodeDecodeError):
        return [], "malformed DNS response"


def query_srv(
    name: str, timeout: float = DEFAULT_TIMEOUT
) -> Tuple[List[str], Optional[str]]:
    """The SRV target names for ``name`` from the system resolver, or an error."""
    response, error = _send_query(name, _TYPE_SRV, timeout)
    if error is not None:
        return [], error
    assert response is not None
    try:
        return parse_srv(response), None
    except (IndexError, struct.error, UnicodeDecodeError):
        return [], "malformed DNS response"


def query_srv_records(
    name: str, timeout: float = DEFAULT_TIMEOUT
) -> Tuple[List[Tuple[str, int]], Optional[str]]:
    """The SRV ``(target, port)`` pairs for ``name`` from the system resolver, or an error."""
    response, error = _send_query(name, _TYPE_SRV, timeout)
    if error is not None:
        return [], error
    assert response is not None
    try:
        return parse_srv_records(response), None
    except (IndexError, struct.error, UnicodeDecodeError):
        return [], "malformed DNS response"


def _rsa_key_bits(public_key: bytes) -> int:
    """The RSA modulus size in bits from a DNSKEY public key (RFC 3110: a 1- or 3-byte
    exponent-length field, the exponent, then the modulus)."""
    if not public_key:
        return 0
    if public_key[0] != 0:
        exponent_length, offset = public_key[0], 1
    else:
        exponent_length, offset = int.from_bytes(public_key[1:3], "big"), 3
    return len(public_key[offset + exponent_length:]) * 8


def parse_dnskeys(response: bytes) -> List[Tuple[int, int]]:
    """The ``(algorithm, RSA key bits)`` of each DNSKEY in a response (RFC 4034 2.1: the rdata
    is flags(2), protocol(1), algorithm(1), then the public key). Key bits is 0 for a non-RSA
    algorithm (its strength is fixed by the curve, not a size)."""
    keys: List[Tuple[int, int]] = []
    for answer_type, rdata_offset, rdlength in _iter_answers(response):
        if answer_type != _TYPE_DNSKEY or rdlength < 4:
            continue
        algorithm = response[rdata_offset + 3]
        public_key = response[rdata_offset + 4:rdata_offset + rdlength]
        bits = _rsa_key_bits(public_key) if algorithm in _RSA_DNSSEC_ALGORITHMS else 0
        keys.append((algorithm, bits))
    return keys


def uses_weak_dnssec_algorithm(domain: str, timeout: float = DEFAULT_TIMEOUT) -> bool:
    """Whether the domain's DNSKEY set signs with weak crypto (RFC 8624).

    Weak means either a deprecated algorithm (RSASHA1/RSAMD5/DSA -- SHA-1/MD5/DSA-based) or an
    RSA key shorter than 2048 bits (even under a modern hash). Either undermines the DANE and
    DNSSEC guarantees the rest of the tool relies on. False when the zone is unsigned,
    unreachable, or signs only with modern algorithms and adequate keys.
    """
    response, error = _send_query(domain, _TYPE_DNSKEY, timeout)
    if error is not None or response is None:
        return False
    try:
        keys = parse_dnskeys(response)
    except (IndexError, struct.error):
        return False
    for algorithm, bits in keys:
        if algorithm in _WEAK_DNSSEC_ALGORITHMS:
            return True
        if algorithm in _RSA_DNSSEC_ALGORITHMS and 0 < bits < 2048:
            return True
    return False


def query_a(
    name: str, timeout: float = DEFAULT_TIMEOUT
) -> Tuple[List[str], Optional[str]]:
    """The IPv4 addresses (A records) for ``name`` from the system resolver, or an error."""
    response, error = _send_query(name, _TYPE_A, timeout)
    if error is not None:
        return [], error
    assert response is not None
    try:
        return parse_a(response), None
    except (IndexError, struct.error):
        return [], "malformed DNS response"


def is_cname_alias(name: str, timeout: float = DEFAULT_TIMEOUT) -> bool:
    """Whether ``name`` is a CNAME alias -- an A query for it comes back through a CNAME.

    RFC 2181 10.3 forbids an MX record's value from being an alias; a sending MTA that
    resolves the exchanger's address sees the CNAME here. Any lookup error is read as "not
    an alias" (fail open: this is advisory hygiene, not a security gate)."""
    response, error = _send_query(name, _TYPE_A, timeout)
    if error is not None:
        return False
    assert response is not None
    try:
        return parse_cname(response) is not None
    except (IndexError, struct.error):
        return False


def query_aaaa(
    name: str, timeout: float = DEFAULT_TIMEOUT
) -> Tuple[List[str], Optional[str]]:
    """The IPv6 addresses (AAAA records) for ``name`` from the system resolver, or an error."""
    response, error = _send_query(name, _TYPE_AAAA, timeout)
    if error is not None:
        return [], error
    assert response is not None
    try:
        return parse_aaaa(response), None
    except (IndexError, struct.error):
        return [], "malformed DNS response"


def query_ptr(
    ip: str, timeout: float = DEFAULT_TIMEOUT
) -> Tuple[List[str], Optional[str]]:
    """The reverse-DNS (PTR) names for an IP address from the system resolver, or an error."""
    name = _reverse_name(ip)
    if name is None:
        return [], "not an IP address"
    response, error = _send_query(name, _TYPE_PTR, timeout)
    if error is not None:
        return [], error
    assert response is not None
    try:
        return parse_ptr(response), None
    except (IndexError, struct.error, UnicodeDecodeError):
        return [], "malformed DNS response"


def _authenticated_fetch(timeout: float) -> resolver.Fetch:
    """A DNSSEC-record fetcher that depends on no third party: resolve iteratively from the
    authoritative servers, falling back to the system resolver only. Transport only -- every
    signature is verified here, against the IANA root key."""
    return resolver.fetch_with_fallback(
        resolver.iterative_fetch(timeout),
        dnssec.live_fetch(timeout, _primary_resolver(), include_public=False),
    )


# TLSA certificate-usage fields (RFC 6698 2.1.1): where the association is anchored.
_DANE_EE_USAGES = (1, 3)  # PKIX-EE, DANE-EE -- bind the end-entity (leaf) certificate
_DANE_CA_USAGES = (0, 2)  # PKIX-TA, DANE-TA -- bind a CA/anchor in the presented chain
_DANE_PKIX_USAGES = (0, 1)  # PKIX-* additionally require ordinary PKIX validation to pass


def _association_data(certificate_der: bytes, selector: int, matching: int) -> Optional[bytes]:
    """A cert's TLSA association data for one (selector, matching), or None if unknown.

    ``selector`` picks the bytes -- the whole certificate (0) or its SubjectPublicKeyInfo
    (1) -- and ``matching`` how they are compared: verbatim (0), SHA-256 (1) or SHA-512
    (2). Together these are every form a TLSA record can take (RFC 6698 2.1.2-2.1.3).
    """
    if selector == 0:
        base = certificate_der
    elif selector == 1:
        try:
            base = spki_der(certificate_der)
        except CertificateError:
            return None  # a certificate whose key we cannot read
    else:
        return None  # a selector this tool does not know
    if matching == 0:
        return base
    if matching == 1:
        return hashlib.sha256(base).digest()
    if matching == 2:
        return hashlib.sha512(base).digest()
    return None  # a matching type this tool does not know


def _record_matches(
    record: TlsaRecord, chain_ders: List[bytes], pkix_valid: Optional[bool]
) -> Optional[bool]:
    """Whether one TLSA record is satisfied: True matched, False not, None indeterminate."""
    if record.usage in _DANE_EE_USAGES:
        candidates = chain_ders[:1]  # the end-entity certificate the server presented
    elif record.usage in _DANE_CA_USAGES:
        # DANE-TA (RFC 7671 5.1): the matched CA must be a trust anchor the leaf actually chains
        # to, not merely any certificate the server stapled alongside it. Keep only certs the
        # leaf's signature path reaches (every link leaf->...->cert verifies), so an attacker
        # cannot staple the domain's real TA next to a leaf it never issued and pass DANE.
        candidates = [
            der for index, der in enumerate(chain_ders)
            if verify_chain_signatures(chain_ders[: index + 1])[0] is True
        ]
    else:
        return None  # a usage this tool does not know
    associations = [
        association
        for association in (
            _association_data(certificate_der, record.selector, record.matching)
            for certificate_der in candidates
        )
        if association is not None
    ]
    if not associations:
        return None  # a selector/matching (or chain) this tool cannot evaluate
    if not any(association == record.data for association in associations):
        return False
    if record.usage in _DANE_PKIX_USAGES and pkix_valid is not True:
        return None  # the binding matches, but its required PKIX validation is unconfirmed
    return True


def _matches_tlsa(
    records: List[TlsaRecord], chain_ders: List[bytes], pkix_valid: Optional[bool]
) -> Optional[bool]:
    """Whether the presented chain satisfies the TLSA records (RFC 6698 2.1).

    DANE authenticates when *any* record matches, so True as soon as one does; False
    when a record we can fully evaluate contradicts the chain and none matches; None
    when no record could be evaluated (unknown fields, or a required PKIX check we did
    not run).
    """
    results = [_record_matches(record, chain_ders, pkix_valid) for record in records]
    if any(result is True for result in results):
        return True
    if any(result is False for result in results):
        return False
    return None


def check_dane(
    host: str,
    port: int,
    chain_ders: List[bytes],
    pkix_valid: Optional[bool],
    timeout: float = DEFAULT_TIMEOUT,
) -> Optional[DaneInfo]:
    """The DANE/TLSA policy at ``_<port>._tcp.<host>``, and whether the chain matches.

    ``host`` is the mail exchanger's name (DANE for SMTP pins the MX host, RFC 7672),
    ``chain_ders`` the presented certificate chain (leaf first) and ``pkix_valid``
    whether ordinary PKIX validation succeeded (None when it was not run) -- all needed
    to judge every TLSA usage, selector and matching type, not just the common one.
    """
    if is_ip_literal(host):
        return None  # TLSA is keyed by domain name
    records, error = query_tlsa(f"_{port}._tcp.{host}", timeout)
    if error is not None:
        return DaneInfo(error=error)
    # DANE is only trustworthy when DNSSEC authenticates it; validate the chain to the root
    # key ourselves, over a fetcher that depends on no third-party recursive resolver.
    fetch = _authenticated_fetch(timeout)
    now = int(time.time())
    if records:
        dnssec_validated: Optional[bool] = dnssec.validate_tlsa(host, port, now, fetch)
    else:
        # No TLSA seen: prove it is *authentically* absent (DNSSEC denial), so "no DANE" is
        # a verified fact, not a stripped or missed lookup. Unproven absence stays None.
        dnssec_validated = dnssec.validate_denial(host, port, now, fetch) or None
    return DaneInfo(
        records=records,
        matches=_matches_tlsa(records, chain_ders, pkix_valid),
        dnssec_validated=dnssec_validated,
    )


def has_authenticated_tlsa(host: str, port: int, timeout: float = DEFAULT_TIMEOUT) -> bool:
    """Whether a DNSSEC-authenticated TLSA record exists at ``_<port>._tcp.<host>``.

    Used to spot a DANE downgrade: a service that should offer TLS -- RFC 7672 makes it
    mandatory once a TLSA record is published -- but presented none. Unlike :func:`check_dane`
    it runs no denial-of-existence proof (absence just means nothing to report), so it is cheap
    to call on an endpoint that never reached TLS. Only an authenticated record counts: an
    unsigned one could be forged, so it grants no DANE guarantee to violate.
    """
    if is_ip_literal(host):
        return False  # TLSA is keyed by domain name
    records, error = query_tlsa(f"_{port}._tcp.{host}", timeout)
    if error is not None or not records:
        return False
    fetch = _authenticated_fetch(timeout)
    return dnssec.validate_tlsa(host, port, int(time.time()), fetch) is True


def check_caa(host: str, timeout: float = DEFAULT_TIMEOUT) -> Optional[CaaInfo]:
    """The CAA policy the mail host publishes, or None for a bare IP.

    ``host`` is the MX exchanger whose certificate is served; CAA governs who may issue
    that certificate (RFC 8659). When records are present they are DNSSEC-authenticated to
    the root: an unsigned CAA policy can be spoofed toward a CA at issuance time, so
    ``dnssec_validated`` records whether the policy the tool reports is genuine.
    """
    if is_ip_literal(host):
        return None  # CAA is keyed by domain name; an address literal has none
    records, error = query_caa(host, timeout)
    if error is not None:
        return CaaInfo(error=error)
    dnssec_validated = None
    if records:
        dnssec_validated = dnssec.validate_records(
            host, _TYPE_CAA, int(time.time()), _authenticated_fetch(timeout)
        )
    return CaaInfo(records=records, dnssec_validated=dnssec_validated)


def check_domain_dnssec(domain: str, timeout: float = DEFAULT_TIMEOUT) -> bool:
    """Whether the domain's zone is DNSSEC-signed, proved by authenticating its MX RRset to
    the IANA root key.

    A ``False`` means the records this tool reads from the domain -- SPF, DKIM, DMARC,
    MTA-STS and the TLSA pins DANE rests on -- are not protected by DNSSEC, so an on-path
    attacker can forge them, and DANE-for-SMTP cannot be used at all. Fails closed: any gap
    in the chain returns ``False``, so ``True`` means genuinely signed.
    """
    if is_ip_literal(domain):
        return False  # an address literal has no zone
    return dnssec.validate_records(
        domain, _TYPE_MX, int(time.time()), _authenticated_fetch(timeout))
