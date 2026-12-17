"""DNSSEC validation of a DANE TLSA record, done independently (RFC 4033-4035, 4034).

DANE is only worth trusting when the TLSA record is authenticated by DNSSEC; otherwise
an on-path attacker can forge the pin. This validates the whole signature chain from the
TLSA record up to the IANA root key -- itself, in code, verifying every RRSIG and DS --
rather than trusting a resolver's "authenticated data" bit. Queries carry the Checking
Disabled bit so a validating resolver hands back the raw records for us to judge, and any
doubt fails closed: an unverifiable chain reports *not validated*, never *validated*.
"""

from __future__ import annotations

import hashlib
import os
import socket
import struct
from typing import Callable, Dict, List, Optional, Tuple

from . import budget
from .crypto import ec, ecdsa, ed25519, rsa
from .names import encode_labels
from .resolver import answers_query, receive_answer

TYPE_DS = 43
TYPE_RRSIG = 46
TYPE_NSEC = 47
TYPE_DNSKEY = 48
TYPE_NSEC3 = 50
TYPE_TLSA = 52
_TYPE_OPT = 41
_TYPE_CNAME = 5
# base32hex (RFC 4648) -- the alphabet NSEC3 owner names are encoded in (order-preserving).
_B32HEX = "0123456789ABCDEFGHIJKLMNOPQRSTUV"

# IANA root key-signing keys, as (key tag -> SHA-256 DS digest). KSK-2017 (20326) is the
# long-standing anchor; KSK-2024 (38696) is its published successor. A root DNSKEY set is
# trusted only if one of its keys hashes to a digest here.
ROOT_ANCHORS: Dict[int, str] = {
    20326: "e06d44b80b8f1d39a95c0b0d7c65d08458e880409bbc683457104237c7f8ec8d",
    38696: "683d2d0acb8c9b712a1948b27f741219298d0a450d612c483af444a4c0fb2b16",
}

# RRSIG/DNSKEY algorithm -> (hash name, family); DS digest type -> hash name. RSASHA1 (5),
# its NSEC3 twin (7) and the SHA-1 DS (type 1) are validated because RFC 8624 3.1/3.3 says a
# validator MUST: they still sign real zones, and refusing them would report a weak-but-sound
# chain as broken. Their weakness is reported on its own (DNSSEC-WEAK-ALGORITHM / -DS-DIGEST).
_RSA_HASHES = {5: "sha1", 7: "sha1", 8: "sha256", 10: "sha512"}
_ECDSA = {13: (ec.P256, "sha256"), 14: (ec.P384, "sha384")}
_ED25519 = 15
_DS_DIGESTS = {1: hashlib.sha1, 2: hashlib.sha256, 4: hashlib.sha384}
#: Every DNSKEY/RRSIG algorithm this validator verifies.
_SUPPORTED_ALGORITHMS = frozenset(_RSA_HASHES) | frozenset(_ECDSA) | {15}
_MAX_ZONES = 12  # a sanity bound on the delegation depth walked
_MAX_NSEC3_ITERATIONS = 100  # RFC 9276 3.2: a higher count is treated as insecure


class _ChainError(Exception):
    """Anything that stops the chain being proven; caught and reported as not validated."""


class _UnansweredError(_ChainError):
    """A query in the chain got no answer (a timeout, a dropped fragment, TCP refused), or
    the root keys did not match the anchor this run trusts: the chain could not be BUILT,
    which says nothing about whether it is valid (RFC 4035 4.3: indeterminate)."""


class _UnsupportedError(_ChainError):
    """The zone signs only with algorithms or DS digests this validator does not implement:
    RFC 4035 5.2 treats such a zone as insecure, never as bogus."""


#: The validation outcomes of :func:`validation_status`.
SECURE, BOGUS, INDETERMINATE, UNSUPPORTED = "secure", "bogus", "indeterminate", "unsupported"


def _read_name(message: bytes, offset: int) -> Tuple[List[bytes], int]:
    """Read a (possibly compressed) DNS name; return its labels and the offset after it."""
    labels: List[bytes] = []
    jumped = False
    cursor = offset
    for _ in range(128):  # bounded: a name has at most 127 labels
        length = message[cursor]
        if length & 0xC0 == 0xC0:
            pointer = struct.unpack(">H", message[cursor : cursor + 2])[0] & 0x3FFF
            if not jumped:
                offset = cursor + 2
            cursor = pointer
            jumped = True
            continue
        if length == 0:
            return labels, (offset if jumped else cursor + 1)
        labels.append(message[cursor + 1 : cursor + 1 + length])
        cursor += 1 + length
    raise _ChainError("name too long")


def _canonical_name(labels: List[bytes]) -> bytes:
    """The wire form of a name, lower-cased and uncompressed (RFC 4034 6.2)."""
    return b"".join(bytes([len(label)]) + label.lower() for label in labels) + b"\x00"


_TYPE_MX = 15  # RDATA: preference(2) + exchange name


def _canonical_rdata(message: bytes, rtype: int, start: int, rdlength: int) -> bytes:
    """RDATA with any embedded domain name uncompressed and lower-cased, the form the
    RRSIG signs (RFC 4034 6.2). A resolver is free to compress the MX exchange name with
    a pointer into the message, and to vary its case; left as wire bytes it would not match
    the signed canonical RDATA and every MX RRset would fail to validate. MX is the only
    name-bearing type this validator checks a signature over -- DNSKEY/DS/TLSA/NSEC3 carry
    no name, and the NSEC next-name is neither compressed (RFC 3597) nor down-cased (RFC
    6840 5.1) -- so every other type is returned as the raw wire RDATA."""
    raw = message[start : start + rdlength]
    if rtype != _TYPE_MX:
        return raw
    exchange, _ = _read_name(message, start + 2)
    return raw[:2] + _canonical_name(exchange)


class _Record:
    __slots__ = ("name", "rdata", "rtype")

    def __init__(self, name: List[bytes], rtype: int, rdata: bytes) -> None:
        self.name = name
        self.rtype = rtype
        self.rdata = rdata


def _parse_answers(message: bytes) -> List[_Record]:
    """The answer-section records of a DNS response."""
    if len(message) < 12:
        raise _ChainError("short DNS message")
    questions = struct.unpack(">H", message[4:6])[0]
    answers = struct.unpack(">H", message[6:8])[0]
    offset = 12
    for _ in range(questions):
        _, offset = _read_name(message, offset)
        offset += 4  # qtype + qclass
    records: List[_Record] = []
    for _ in range(answers):
        name, offset = _read_name(message, offset)
        rtype, _rclass, _ttl, rdlength = struct.unpack(">HHIH", message[offset : offset + 10])
        offset += 10
        records.append(_Record(name, rtype, _canonical_rdata(message, rtype, offset, rdlength)))
        offset += rdlength
    return records


class _Rrsig:
    __slots__ = (
        "algorithm",
        "expiration",
        "inception",
        "key_tag",
        "labels",
        "original_ttl",
        "signature",
        "signed_rdata",
        "signer",
        "type_covered",
    )

    def __init__(self, rdata: bytes) -> None:
        (self.type_covered, self.algorithm, self.labels, self.original_ttl,
         self.expiration, self.inception, self.key_tag) = struct.unpack(">HBBIIIH", rdata[:18])
        self.signer, end = _read_name(rdata, 18)
        self.signed_rdata = rdata[:end]  # the RRSIG RDATA up to and including the signer name
        self.signature = rdata[end:]


def _key_tag(dnskey_rdata: bytes) -> int:
    """The key tag of a DNSKEY (RFC 4034 appendix B)."""
    total = sum(
        (byte << 8) if index % 2 == 0 else byte for index, byte in enumerate(dnskey_rdata)
    )
    total += (total >> 16) & 0xFFFF
    return total & 0xFFFF


def _dnskeys(records: List[_Record]) -> Dict[int, bytes]:
    return {
        _key_tag(record.rdata): record.rdata
        for record in records
        if record.rtype == TYPE_DNSKEY
    }


def _rrset(records: List[_Record], rtype: int) -> Tuple[List[bytes], List[bytes]]:
    """The owner name and the RDATAs of the RRset of ``rtype`` (raises if absent)."""
    matching = [record for record in records if record.rtype == rtype]
    if not matching:
        raise _ChainError(f"no RRset of type {rtype}")
    return matching[0].name, [record.rdata for record in matching]


def _rrsig_for(records: List[_Record], rtype: int) -> _Rrsig:
    for record in records:
        if record.rtype == TYPE_RRSIG:
            signature = _Rrsig(record.rdata)
            if signature.type_covered == rtype:
                return signature
    raise _ChainError(f"no RRSIG covering type {rtype}")


def _signed_data(owner: List[bytes], rdatas: List[bytes], signature: _Rrsig) -> bytes:
    """The bytes an RRSIG signs: its RDATA, then each RR canonical and RDATA-sorted.

    When the owner has more labels than the RRSIG's Labels field, the RRset was synthesised
    from a wildcard, and the name hashed into the signature is ``*.<the rightmost Labels labels>``
    rather than the queried owner (RFC 4035 5.3.2); reconstructing it lets a wildcard-signed
    TLSA/MX validate instead of being rejected as unauthenticated.
    """
    name = _canonical_name(
        owner if len(owner) <= signature.labels else [b"*", *owner[len(owner) - signature.labels:]]
    )
    records = [
        name + struct.pack(">HHIH", signature.type_covered, 1, signature.original_ttl, len(rdata))
        + rdata
        for rdata in sorted(rdatas)  # RRs ordered by their RDATA (RFC 4034 6.3)
    ]
    return signature.signed_rdata + b"".join(records)


def _verify_signature(dnskey_rdata: bytes, signature: _Rrsig, message: bytes) -> bool:
    """Verify one RRSIG signature under a DNSKEY, dispatched on the algorithm."""
    public = dnskey_rdata[4:]  # after flags(2) + protocol(1) + algorithm(1)
    algorithm = signature.algorithm
    if algorithm in _RSA_HASHES:
        if public[0] == 0:  # a 3-byte exponent length (RFC 3110)
            exponent_length = struct.unpack(">H", public[1:3])[0]
            exponent = int.from_bytes(public[3 : 3 + exponent_length], "big")
            modulus = int.from_bytes(public[3 + exponent_length :], "big")
        else:
            exponent_length = public[0]
            exponent = int.from_bytes(public[1 : 1 + exponent_length], "big")
            modulus = int.from_bytes(public[1 + exponent_length :], "big")
        return rsa.verify_pkcs1(modulus, exponent, signature.signature, message,
                                _RSA_HASHES[algorithm])
    if algorithm in _ECDSA:
        curve, hash_name = _ECDSA[algorithm]
        half = len(signature.signature) // 2
        r = int.from_bytes(signature.signature[:half], "big")
        s = int.from_bytes(signature.signature[half:], "big")
        return ecdsa.verify(curve, b"\x04" + public, r, s, message, hash_name)
    if algorithm == _ED25519:
        return ed25519.verify(public, message, signature.signature)
    # Ed448 (16), GOST, a private algorithm...: not "did not verify" -- not verifiable here.
    raise _UnsupportedError(f"DNSSEC algorithm {algorithm} is not implemented")


def _verify_rrset(
    records: List[_Record], rtype: int, keys: Dict[int, bytes], now: int
) -> None:
    """Verify the ``rtype`` RRset in ``records`` under one of ``keys``; raise on any failure."""
    owner, rdatas = _rrset(records, rtype)
    signature = _rrsig_for(records, rtype)
    if not signature.inception <= now <= signature.expiration:
        raise _ChainError("RRSIG outside its validity period")
    key = keys.get(signature.key_tag)
    if key is None:
        raise _ChainError("no DNSKEY matches the RRSIG key tag")
    if not _verify_signature(key, signature, _signed_data(owner, rdatas, signature)):
        raise _ChainError("RRSIG signature did not verify")


def _ds_matches(owner: List[bytes], dnskey_rdata: bytes, ds_rdata: bytes) -> bool:
    """Whether a DNSKEY hashes to a DS record (RFC 4034 5.1.4)."""
    key_tag, _algorithm, digest_type = struct.unpack(">HBB", ds_rdata[:4])
    hasher = _DS_DIGESTS.get(digest_type)
    if hasher is None or key_tag != _key_tag(dnskey_rdata):
        return False
    return hasher(_canonical_name(owner) + dnskey_rdata).hexdigest() == ds_rdata[4:].hex()


def _authenticated_keys(
    dnskey_records: List[_Record], owner: List[bytes], now: int,
    anchor: Callable[[bytes], bool],
) -> Dict[int, bytes]:
    """The zone's DNSKEYs, once the DNSKEY RRset is validated by an RRSIG whose key is BOTH in
    the set AND vouched for by ``anchor`` (a root trust anchor, or a DS from the parent).

    It is not enough for the set to merely *contain* an anchored key while *some* key signs it
    (RFC 4035 5.2): an on-path attacker -- who controls the response by design -- could serve the
    real anchored key K alongside a key M of their own and self-sign the set with M (K's private
    key is never needed). The anchored key must be the one whose signature validates the set, so
    the signer is looked up by the DNSKEY RRSIG's key tag and that specific key must be anchored.
    """
    keys = _dnskeys(dnskey_records)
    owner_name, rdatas = _rrset(dnskey_records, TYPE_DNSKEY)
    unsupported = False
    for record in dnskey_records:
        if record.rtype != TYPE_RRSIG:
            continue
        signature = _Rrsig(record.rdata)
        if signature.type_covered != TYPE_DNSKEY:
            continue
        key = keys.get(signature.key_tag)
        if key is None or not anchor(key) or not signature.inception <= now <= signature.expiration:
            continue  # a self-signed or expired RRSIG by a non-anchored key does not count
        try:
            if _verify_signature(key, signature, _signed_data(owner_name, rdatas, signature)):
                return keys
        except _UnsupportedError:
            unsupported = True  # another RRSIG, in an algorithm we have, may still verify
    if unsupported:
        raise _UnsupportedError("the DNSKEY RRset is signed only with an unsupported algorithm")
    raise _ChainError("the DNSKEY RRset is not validated by an anchored key")


def _root_anchor(dnskey_rdata: bytes) -> bool:
    digest = hashlib.sha256(b"\x00" + dnskey_rdata).hexdigest()
    return ROOT_ANCHORS.get(_key_tag(dnskey_rdata)) == digest


def _ds_anchor(owner: List[bytes], ds_rdatas: List[bytes]) -> Callable[[bytes], bool]:
    """An anchor that accepts a DNSKEY vouched for by one of the parent's DS records."""
    def anchor(dnskey_rdata: bytes) -> bool:
        return any(_ds_matches(owner, dnskey_rdata, ds) for ds in ds_rdatas)
    return anchor


def validate_tlsa(
    host: str, port: int, now: int, fetch: Callable[[str, int], Optional[bytes]]
) -> bool:
    """Whether the TLSA record for ``_<port>._tcp.<host>`` is authenticated by DNSSEC to the
    IANA root key. Fails closed: any gap in the chain returns ``False``."""
    return validate_records(f"_{port}._tcp.{host}", TYPE_TLSA, now, fetch)


def validate_records(
    owner: str, rtype: int, now: int, fetch: Callable[[str, int], Optional[bytes]]
) -> bool:
    """Whether the RRset of ``rtype`` at ``owner`` is authenticated by DNSSEC to the IANA
    root key -- the RRSIG verifies under DNSKEYs whose chain of DS records walks up to a
    hardcoded root anchor. Fails closed: any gap returns ``False``, so a caller may treat
    ``True`` as "these records are genuine" and anything else as "not proven"."""
    return validation_status(owner, rtype, now, fetch) == SECURE


def validation_status(
    owner: str, rtype: int, now: int, fetch: Callable[[str, int], Optional[bytes]]
) -> str:
    """How the RRset of ``rtype`` at ``owner`` validates: :data:`SECURE` (authenticated to
    the root anchor), :data:`BOGUS` (the chain was built and does not validate, or a link is
    missing from it), :data:`INDETERMINATE` (a query got no answer, or the root keys do not
    match this run's anchor: nothing can be said) or :data:`UNSUPPORTED` (the zone signs only
    with algorithms or digests this validator does not implement: insecure for it, RFC 4035
    5.2, never broken)."""
    try:
        return SECURE if _validate_rrset(owner, rtype, now, fetch) else BOGUS
    except _UnansweredError:
        return INDETERMINATE
    except _UnsupportedError:
        return UNSUPPORTED
    except (_ChainError, struct.error, IndexError, ValueError):
        return BOGUS


def _fetch_records(
    fetch: Callable[[str, int], Optional[bytes]], name: str, rtype: int
) -> List[_Record]:
    response = fetch(name, rtype)
    if response is None:
        raise _UnansweredError(f"no response for {name}/{rtype}")
    return _parse_answers(response)


def _dotted(labels: List[bytes]) -> str:
    return ".".join(label.decode("ascii", "replace") for label in labels)


def _authenticated_zone_keys(
    zone: List[bytes], now: int, fetch: Callable[[str, int], Optional[bytes]]
) -> Dict[int, bytes]:
    """The DNSKEYs of ``zone``, authenticated by walking the DS chain to the root anchor.

    Walks up from ``zone`` to the root deriving each parent structurally (the child minus its
    leftmost label), then validates top-down: the root DNSKEY anchored to IANA, and each child's
    DNSKEY vouched for by its parent's DS."""
    chain: List[Tuple[List[bytes], List[_Record]]] = []
    current = zone
    for _ in range(_MAX_ZONES):
        if not current:  # reached the root
            break
        ds_records = _fetch_records(fetch, _dotted(current), TYPE_DS)
        # A DS RRset is owned by the delegated child and signed by its structural parent -- the
        # child with its leftmost label removed (RFC 4035 5.2, RFC 4033 5). The parent MUST be
        # derived structurally, never read from the DS RRSIG's signer: otherwise an attacker who
        # owns any DNSSEC-signed zone (a real chain to the root) could serve a DS for someone
        # else's child signed by their own key, graft their own DNSKEY as that child's, and every
        # record under the victim name would validate -- a full authentication bypass. Binding the
        # DS owner to the queried zone and climbing by label makes the later _verify_rrset check
        # the DS under the *real* parent's keys, which the attacker cannot forge.
        ds_owner, _ds_rdatas = _rrset(ds_records, TYPE_DS)
        if _canonical_name(ds_owner) != _canonical_name(current):
            raise _ChainError("the DS owner does not match the delegated zone")
        chain.append((current, ds_records))
        current = current[1:]
    else:
        raise _ChainError("delegation too deep")

    try:
        keys = _authenticated_keys(_fetch_records(fetch, ".", TYPE_DNSKEY), [], now,
                                   _root_anchor)
    except (_UnansweredError, _UnsupportedError):
        raise
    except _ChainError as exc:
        # The root keys do not match the anchor this run trusts (an internal root, a zone
        # signed under a private anchor): the chain cannot be built from here at all.
        raise _UnansweredError(f"the root DNSKEY set does not match the trust anchor: {exc}") \
            from exc
    for zone_labels, ds_records in reversed(chain):
        _verify_rrset(ds_records, TYPE_DS, keys, now)  # the DS set is signed by the parent
        _, ds_rdatas = _rrset(ds_records, TYPE_DS)
        if not any(struct.unpack(">HBB", ds[:4])[1] in _SUPPORTED_ALGORITHMS
                   and struct.unpack(">HBB", ds[:4])[2] in _DS_DIGESTS for ds in ds_rdatas):
            # RFC 4035 5.2: no DS this validator can use -> the zone is insecure for it.
            raise _UnsupportedError("no DS record uses a supported algorithm and digest")
        dnskey_records = _fetch_records(fetch, _dotted(zone_labels), TYPE_DNSKEY)
        keys = _authenticated_keys(dnskey_records, zone_labels, now,
                                   _ds_anchor(zone_labels, ds_rdatas))
    return keys


def _labels(name: str) -> List[bytes]:
    """The wire labels of a dotted domain name (the root, or a trailing dot, yields no labels)."""
    return [label.encode("ascii", "replace") for label in name.split(".") if label]


def _in_bailiwick(signer: List[bytes], owner: List[bytes]) -> bool:
    """Whether ``signer`` is the zone that contains ``owner`` -- its labels are a tail of the
    owner's, compared canonically (RFC 4035 5.3.1: the RRSIG Signer's Name is the signing zone,
    which is the owner itself or an ancestor of it)."""
    if len(signer) > len(owner):
        return False
    tail = owner[len(owner) - len(signer):]
    return [label.lower() for label in signer] == [label.lower() for label in tail]


def _validate_rrset(
    owner: str, rtype: int, now: int, fetch: Callable[[str, int], Optional[bytes]]
) -> bool:
    response = fetch(owner, rtype)
    if response is None:
        raise _UnansweredError(f"no response for {owner}/{rtype}")
    records = _parse_answers(response)
    record_owner, _rdatas = _rrset(records, rtype)
    signature = _rrsig_for(records, rtype)
    zone = signature.signer  # the zone that signed this RRset
    # Bind the signature to the queried name (RFC 4035 5.3.1). Without this, an attacker who
    # controls any DNSSEC-signed zone (a real DS->root chain) can sign an RRset for someone
    # else's name with their own key and it would validate: the RRset owner must be the name we
    # asked for, and the signer must be that name's own zone (itself or an ancestor), not an
    # unrelated zone whose chain merely reaches the root.
    if _canonical_name(record_owner) != _canonical_name(_labels(owner)):
        raise _ChainError("the RRset owner does not match the queried name")
    if not _in_bailiwick(zone, record_owner):
        raise _ChainError("the RRSIG signer is not in bailiwick for the owner")
    keys = _authenticated_zone_keys(zone, now, fetch)
    _verify_rrset(records, rtype, keys, now)
    if len(record_owner) > signature.labels:
        _prove_wildcard_expansion(response, record_owner, signature.labels, zone, keys, now)
    return True


def _prove_wildcard_expansion(
    response: bytes, qname: List[bytes], labels: int, zone: List[bytes],
    keys: Dict[int, bytes], now: int,
) -> None:
    """A wildcard-synthesised answer counts only with the proof that the exact name does not
    exist (RFC 4035 5.3.4, RFC 5155 8.8): an NSEC that covers the queried name, or an NSEC3
    that covers the *next closer* name -- the closest encloser (the wildcard's parent, the
    rightmost ``labels`` labels) plus one label. Without it, a wildcard signature replayed for
    a name that does exist (with its own TLSA or MX) would validate in its place."""
    _answers, authority = _parse_answer_and_authority(response)
    in_zone = [record for record in authority
               if _in_bailiwick(zone, record.name) or record.rtype == TYPE_RRSIG]
    next_closer = qname[len(qname) - labels - 1:]
    nsec3_records = [record for record in in_zone if record.rtype == TYPE_NSEC3]
    if nsec3_records:
        _verify_each(in_zone, TYPE_NSEC3, keys, now)
        parsed = [_Nsec3(record) for record in nsec3_records]
        if parsed[0].iterations > _MAX_NSEC3_ITERATIONS:
            raise _ChainError("NSEC3 iteration count too high")
        target = _nsec3_hash(next_closer, parsed[0].salt, parsed[0].iterations)
        if any(_covers(record.owner_hash, target, record.next_hash) for record in parsed):
            return
        raise _ChainError("no NSEC3 covers the next closer name of a wildcard answer")
    nsec_records = [record for record in in_zone if record.rtype == TYPE_NSEC]
    if nsec_records:
        _verify_each(in_zone, TYPE_NSEC, keys, now)
        if any(_covers_name(owner, qname, next_name)
               for owner, next_name, _bitmap in map(_parse_nsec, nsec_records)):
            return
        raise _ChainError("no NSEC covers the name of a wildcard answer")
    raise _ChainError("a wildcard answer without the proof that the name does not exist")


# --------------------------------------------------------------------------- #
# Authenticated denial of existence (NSEC3 and NSEC): the TLSA is genuinely absent
# --------------------------------------------------------------------------- #


def _parse_answer_and_authority(message: bytes) -> Tuple[List[_Record], List[_Record]]:
    """The answer and authority sections of a DNS response (owner names kept)."""
    if len(message) < 12:
        raise _ChainError("short DNS message")
    _questions, answers, authority, _additional = struct.unpack(">HHHH", message[4:12])
    offset = 12
    for _ in range(_questions):
        _, offset = _read_name(message, offset)
        offset += 4
    sections: List[List[_Record]] = [[], []]
    for index, count in enumerate((answers, authority)):
        for _ in range(count):
            name, offset = _read_name(message, offset)
            rtype, _cls, _ttl, rdlength = struct.unpack(">HHIH", message[offset : offset + 10])
            offset += 10
            sections[index].append(_Record(name, rtype, message[offset : offset + rdlength]))
            offset += rdlength
    return sections[0], sections[1]


def _b32hex_decode(label: str) -> bytes:
    """Decode a base32hex (RFC 4648) NSEC3 owner label into the raw hash bytes."""
    bits = value = 0
    out = bytearray()
    for character in label:
        value = (value << 5) | _B32HEX.index(character)
        bits += 5
        if bits >= 8:
            bits -= 8
            out.append((value >> bits) & 0xFF)
    return bytes(out)


def _nsec3_hash(labels: List[bytes], salt: bytes, iterations: int) -> bytes:
    """The NSEC3 hash of a name: SHA-1 of its wire form, iterated with the salt (RFC 5155)."""
    digest = hashlib.sha1(_canonical_name(labels) + salt).digest()
    for _ in range(iterations):
        digest = hashlib.sha1(digest + salt).digest()
    return digest


class _Nsec3:
    __slots__ = ("bitmap", "iterations", "next_hash", "opt_out", "owner_hash", "salt")

    def __init__(self, record: _Record) -> None:
        rdata = record.rdata
        salt_length = rdata[4]
        self.salt = rdata[5 : 5 + salt_length]
        cursor = 5 + salt_length
        hash_length = rdata[cursor]
        self.next_hash = rdata[cursor + 1 : cursor + 1 + hash_length]
        self.bitmap = rdata[cursor + 1 + hash_length :]
        self.iterations = int.from_bytes(rdata[2:4], "big")
        self.opt_out = bool(rdata[1] & 1)
        self.owner_hash = _b32hex_decode(record.name[0].decode("ascii"))


def _type_in_bitmap(bitmap: bytes, rtype: int) -> bool:
    """Whether ``rtype`` is set in an NSEC/NSEC3 type bitmap (RFC 4034 4.1.2)."""
    window, bit = rtype >> 8, rtype & 0xFF
    cursor = 0
    while cursor + 2 <= len(bitmap):
        block, length = bitmap[cursor], bitmap[cursor + 1]
        data = bitmap[cursor + 2 : cursor + 2 + length]
        if block == window:
            index = bit >> 3
            return index < len(data) and bool(data[index] & (0x80 >> (bit & 7)))
        cursor += 2 + length
    return False


def _covers(owner: bytes, target: bytes, next_owner: bytes) -> bool:
    """Whether an NSEC3's [owner, next) hash range covers ``target`` (with wrap-around)."""
    if owner < next_owner:
        return owner < target < next_owner
    return target > owner or target < next_owner  # the last NSEC3 wraps past the apex


def _denies_tlsa(qname: List[bytes], records: List[_Nsec3]) -> bool:
    """Whether the NSEC3 set proves no TLSA exists at ``qname`` (RFC 5155 8)."""
    salt, iterations = records[0].salt, records[0].iterations
    if iterations > _MAX_NSEC3_ITERATIONS:
        # RFC 9276 3.2: refuse a high iteration count rather than spend the work, so a zone
        # signed by an attacker cannot burn validator CPU by inflating the hashing per query.
        raise _ChainError("NSEC3 iteration count too high")
    owners = {record.owner_hash for record in records}
    query_hash = _nsec3_hash(qname, salt, iterations)
    for record in records:  # NODATA: the name exists but carries no TLSA (nor a CNAME)
        if record.owner_hash == query_hash:
            return not _type_in_bitmap(record.bitmap, TYPE_TLSA) \
                and not _type_in_bitmap(record.bitmap, _TYPE_CNAME)
    # NXDOMAIN: the closest-encloser proof -- the closest existing ancestor, plus NSEC3s
    # covering the next-closer name and the wildcard, proving neither exists.
    closest_encloser = None
    for index in range(1, len(qname) + 1):
        if _nsec3_hash(qname[index:], salt, iterations) in owners:
            closest_encloser = qname[index:]
            break
    if closest_encloser is None:
        return False
    next_closer = qname[len(qname) - len(closest_encloser) - 1 :]
    wildcard = [b"*", *closest_encloser]

    def covered(name: List[bytes], opt_out_counts: bool) -> bool:
        target = _nsec3_hash(name, salt, iterations)
        return any(_covers(r.owner_hash, target, r.next_hash) and (opt_out_counts or not r.opt_out)
                   for r in records)

    # An Opt-Out NSEC3 covering the next closer name proves only that no *signed* name is
    # there: an unsigned delegation may be (RFC 5155 6 and 8.3, "insecure delegation"), and
    # its TLSA, if any, is outside DNSSEC. That is not an authenticated absence.
    return covered(next_closer, opt_out_counts=False) and covered(wildcard, opt_out_counts=True)


def _verify_each(
    authority: List[_Record], rtype: int, keys: Dict[int, bytes], now: int
) -> None:
    """Verify every ``rtype`` record's RRSIG (each has its own owner, so its own RRset)."""
    owners = {tuple(record.name) for record in authority if record.rtype == rtype}
    for owner in owners:
        subset = [record for record in authority if tuple(record.name) == owner]
        _verify_rrset(subset, rtype, keys, now)


# --- NSEC (non-hashed) denial: the same proof over plain, canonically-ordered names ------ #


def _name_key(labels: List[bytes]) -> List[bytes]:
    """A name as its labels in canonical DNS order (RFC 4034 6.1): lower-cased and compared
    from the rightmost label, so Python's list/bytes ordering matches the wire ordering."""
    return [label.lower() for label in reversed(labels)]


def _covers_name(owner: List[bytes], target: List[bytes], next_name: List[bytes]) -> bool:
    """Whether an NSEC's [owner, next) name range covers ``target`` (with wrap-around)."""
    owner_key, target_key, next_key = _name_key(owner), _name_key(target), _name_key(next_name)
    if owner_key < next_key:
        return owner_key < target_key < next_key
    return target_key > owner_key or target_key < next_key  # the last NSEC wraps past the apex


def _common_suffix(first: List[bytes], second: List[bytes]) -> List[bytes]:
    """The longest run of trailing labels two names share (case-insensitively)."""
    shared: List[bytes] = []
    for left, right in zip(reversed(first), reversed(second)):
        if left.lower() != right.lower():
            break
        shared.append(left)
    return list(reversed(shared))


def _parse_nsec(record: _Record) -> Tuple[List[bytes], List[bytes], bytes]:
    """An NSEC record as (owner, next-owner name, type bitmap). The next name is uncompressed
    in NSEC RDATA (RFC 4034 4.1.1), so it is read straight from the RDATA."""
    next_name, offset = _read_name(record.rdata, 0)
    return record.name, next_name, record.rdata[offset:]


def _denies_tlsa_nsec(
    qname: List[bytes], records: List[Tuple[List[bytes], List[bytes], bytes]]
) -> bool:
    """Whether the NSEC set proves no TLSA exists at ``qname`` (RFC 4035 5.4)."""
    query_key = _name_key(qname)
    for owner, _next, bitmap in records:  # NODATA: the name exists but carries no TLSA/CNAME
        if _name_key(owner) == query_key:
            return not _type_in_bitmap(bitmap, TYPE_TLSA) \
                and not _type_in_bitmap(bitmap, _TYPE_CNAME)
    # NXDOMAIN: an NSEC covers the name, and one covers the wildcard at its closest encloser
    # (the deepest ancestor of qname that an in-range endpoint shows to exist).
    covering = [rec for rec in records if _covers_name(rec[0], qname, rec[1])]
    if not covering:
        return False
    owner, next_name, _bitmap = covering[0]
    closest_encloser = max(
        _common_suffix(qname, owner), _common_suffix(qname, next_name), key=len
    )
    wildcard = [b"*", *closest_encloser]
    return any(_covers_name(rec[0], wildcard, rec[1]) for rec in records)


def validate_denial(
    host: str, port: int, now: int, fetch: Callable[[str, int], Optional[bytes]]
) -> bool:
    """Whether DNSSEC authentically proves that ``_<port>._tcp.<host>`` has no TLSA record
    (an NSEC3 or NSEC denial validated to the root). ``True`` means DANE is genuinely not
    configured, not merely unseen. Fails closed: any gap returns ``False``."""
    try:
        return _validate_denial(host, port, now, fetch)
    except (_ChainError, struct.error, IndexError, ValueError):
        return False


def _validate_denial(
    host: str, port: int, now: int, fetch: Callable[[str, int], Optional[bytes]]
) -> bool:
    response = fetch(f"_{port}._tcp.{host}", TYPE_TLSA)
    if response is None:
        raise _ChainError("no response")
    answers, authority = _parse_answer_and_authority(response)
    if any(record.rtype == TYPE_TLSA for record in answers):
        return False  # a TLSA is present -- this is not a denial
    qname = [part.encode("ascii") for part in f"_{port}._tcp.{host}".split(".") if part]
    nsec3_records = [record for record in authority if record.rtype == TYPE_NSEC3]
    if nsec3_records:
        keys = _denial_zone_keys(authority, TYPE_NSEC3, qname, now, fetch)
        _verify_each(authority, TYPE_NSEC3, keys, now)
        return _denies_tlsa(qname, [_Nsec3(record) for record in nsec3_records])
    nsec_records = [record for record in authority if record.rtype == TYPE_NSEC]
    if nsec_records:
        keys = _denial_zone_keys(authority, TYPE_NSEC, qname, now, fetch)
        _verify_each(authority, TYPE_NSEC, keys, now)
        return _denies_tlsa_nsec(qname, [_parse_nsec(record) for record in nsec_records])
    raise _ChainError("no NSEC/NSEC3 records to prove absence")


def _denial_zone_keys(
    authority: List[_Record], rtype: int, qname: List[bytes], now: int,
    fetch: Callable[[str, int], Optional[bytes]],
) -> Dict[int, bytes]:
    """The authenticated DNSKEYs of the zone that signed the ``rtype`` denial records.

    Like the positive path, the denial signer must be the queried name's own zone (RFC 4035
    5.3.1): otherwise an attacker who controls any DNSSEC-signed zone could sign a forged
    'no TLSA exists' proof for someone else's name and strip DANE while the tool reports the
    absence as genuine. Each denial record is then verified under this zone's keys, so an NSEC3
    smuggled from another zone cannot slip in unsigned."""
    zone = _rrsig_for(
        [record for record in authority if record.rtype == TYPE_RRSIG], rtype
    ).signer
    if not _in_bailiwick(zone, qname):
        raise _ChainError("the denial signer is not in bailiwick for the queried name")
    return _authenticated_zone_keys(zone, now, fetch)


# --------------------------------------------------------------------------- #
# Transport: raw DNS over UDP, asking a resolver not to validate (we do)
# --------------------------------------------------------------------------- #

def _transaction_id() -> bytes:
    """A fresh, unpredictable 16-bit DNS query ID (RFC 5452 4.4), to resist off-path forgery."""
    return os.urandom(2)


def _build_query(name: str, rtype: int) -> bytes:
    """The query for ``name``/``rtype``; ``ValueError`` for a name the wire cannot carry."""
    labels = encode_labels(name.lower())  # the canonical form: lower case, uncompressed
    header = _transaction_id() + struct.pack(">H", 0x0110) + struct.pack(">HHHH", 1, 0, 0, 1)
    question = labels + struct.pack(">HH", rtype, 1)
    opt = b"\x00" + struct.pack(">HHIH", _TYPE_OPT, 4096, 0x00008000, 0)  # EDNS0, DO bit
    return header + question + opt


def _recv_exactly(sock: socket.socket, count: int) -> bytes:
    data = b""
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise OSError("connection closed mid-answer")
        data += chunk
    return data


def _query_tcp(resolver: str, packet: bytes, timeout: float) -> bytes:
    """The same query over TCP (RFC 7766, a 2-byte length each way), for an answer that did not
    fit in UDP; empty when TCP fails too."""
    try:
        sock = budget.stream(resolver, 53, timeout, filtered=False)
    except OSError:
        return b""
    try:
        sock.settimeout(timeout)
        sock.sendall(struct.pack(">H", len(packet)) + packet)
        return _recv_exactly(sock, struct.unpack(">H", _recv_exactly(sock, 2))[0])
    except OSError:
        return b""
    finally:
        sock.close()


def _query(name: str, rtype: int, resolvers: List[str], timeout: float) -> Optional[bytes]:
    try:
        packet = _build_query(name, rtype)
    except ValueError:
        return None  # not a name (a label from a hostile answer): nothing to ask
    question_length = len(packet) - 12 - 11  # the header before it, the EDNS0 OPT RR after it
    for resolver in resolvers:
        try:
            sock = budget.datagram(resolver, 53, filtered=False)
        except OSError:
            continue
        try:
            wait = budget.clamp(timeout)
            sock.send(packet)
            response = receive_answer(sock, packet, question_length, wait)
        except OSError:
            continue
        finally:
            sock.close()
        # A truncated answer (TC bit) is asked again over TCP: a signed RRset can outgrow the UDP
        # size a resolver allows (1232 bytes is the usual cap), and a DANE 3 0 0 TLSA -- the whole
        # certificate -- or a large DNSKEY set always does. Dropping it made a sound chain read as
        # not validated (DANE-NOT-DNSSEC on a signed zone).
        if response[2] & 0x02:
            response = _query_tcp(resolver, packet, timeout)
        # Take the first usable answer: it must answer the query -- ID, QR and question (RFC 5452
        # 4.4 -- anything else is a spoofed or stale datagram), it must not be truncated, and it
        # must carry either NOERROR or NXDOMAIN. NXDOMAIN (rcode 3) is a legitimate authenticated
        # denial of existence -- the NSEC/NSEC3 proof that a name (e.g. a _<port>._tcp TLSA)
        # genuinely does not exist -- which validate_denial must see; treating it as an error
        # would leave every absence unprovable. A real resolver error (SERVFAIL, REFUSED, ...) is
        # skipped for the next.
        if (answers_query(response, packet, question_length)
                and not response[2] & 0x02 and (response[3] & 0x0F) in (0, 3)):
            return response
    return None


def live_fetch(
    timeout: float, resolvers: List[str]
) -> Callable[[str, int], Optional[bytes]]:
    """A record fetcher over UDP (TCP for a truncated answer), trying ``resolvers`` in order:
    the configured ones (``--dns-server``, else the system's). The resolver is transport only
    -- every signature is verified here against the root key."""
    servers = list(resolvers)

    def fetch(name: str, rtype: int) -> Optional[bytes]:
        return _query(name, rtype, servers, timeout)

    return fetch
