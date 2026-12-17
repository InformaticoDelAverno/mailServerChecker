"""The finite-field Diffie-Hellman groups of RFC 7919 (ffdhe2048 to ffdhe8192).

Each prime is p = 2^b - 2^(b-64) + {[2^(b-130) e] + X} * 2^64 - 1, with e the base of the
natural logarithm and X the constant RFC 7919 gives per size (Appendix A); the generator is 2.
They are derived here from that formula instead of being copied as hexadecimal, and the unit
tests compare them with OpenSSL's. Not constant time: for reading a server's flight, as the rest
of this package.
"""

from __future__ import annotations

import os
from typing import Dict, Optional, Tuple

#: The supported_groups code of each group: (bits, X of RFC 7919 Appendix A).
_GROUPS: Dict[int, Tuple[int, int]] = {
    0x0100: (2048, 560316), 0x0101: (3072, 2625351), 0x0102: (4096, 5736041),
    0x0103: (6144, 15705020), 0x0104: (8192, 10965728),
}
_PRIMES: Dict[int, int] = {}


def _e_bits(bits: int) -> int:
    """floor(e * 2^bits), from the series sum 1/k! in fixed point (200 guard bits)."""
    scale = bits + 200
    total, term, k = 0, 1 << scale, 1
    while term:
        total += term
        term //= k
        k += 1
    return total >> 200


def prime(group: int) -> int:
    """The prime of an RFC 7919 group (a ``KeyError`` for a code that is not one)."""
    if group not in _PRIMES:
        bits, x = _GROUPS[group]
        _PRIMES[group] = (2 ** bits - 2 ** (bits - 64)
                          + ((_e_bits(bits - 130)) + x) * 2 ** 64 - 1)
    return _PRIMES[group]


def keypair(group: int) -> Tuple[int, bytes]:
    """A private exponent (256 bits, enough for every size here: RFC 7919 5.2) and the public
    value 2^x mod p, padded to the length of p as TLS 1.3 sends it (RFC 8446 4.2.8.1)."""
    p = prime(group)
    private = int.from_bytes(os.urandom(32), "big") | 1
    return private, pow(2, private, p).to_bytes((p.bit_length() + 7) // 8, "big")


def shared(group: int, private: int, peer: bytes) -> Optional[bytes]:
    """The shared secret, padded to the length of p (RFC 8446 7.4.1), or ``None`` for a peer
    value outside 1 < y < p-1 (RFC 7919 5.1) or of the wrong length."""
    p = prime(group)
    size = (p.bit_length() + 7) // 8
    y = int.from_bytes(peer, "big")
    valid = len(peer) == size and 1 < y < p - 1
    return pow(y, private, p).to_bytes(size, "big") if valid else None
