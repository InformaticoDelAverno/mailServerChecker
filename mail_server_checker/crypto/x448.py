"""X448 (RFC 7748): the Diffie-Hellman function on Curve448.

Like :mod:`.x25519`: implemented here so a TLS 1.3 server whose only group is X448 can be read
without a crypto library. Not constant time; it never protects real traffic.
"""

from __future__ import annotations

from typing import Tuple

_P = 2 ** 448 - 2 ** 224 - 1
_A24 = 39081


def _cswap(swap: int, a: int, b: int) -> Tuple[int, int]:
    return a + swap * (b - a), b + swap * (a - b)


def x448(scalar: bytes, u: bytes) -> bytes:
    """The X448 function: scalar multiplication on Curve448 (RFC 7748 5)."""
    clamped = bytearray(scalar[:56])
    clamped[0] &= 252
    clamped[55] |= 128
    k = int.from_bytes(clamped, "little")
    x1 = int.from_bytes(u[:56], "little") % _P
    x2, z2, x3, z3 = 1, 0, x1, 1
    swap = 0
    for t in range(447, -1, -1):
        bit = (k >> t) & 1
        swap ^= bit
        x2, x3 = _cswap(swap, x2, x3)
        z2, z3 = _cswap(swap, z2, z3)
        swap = bit
        a = (x2 + z2) % _P
        aa = a * a % _P
        b = (x2 - z2) % _P
        bb = b * b % _P
        e = (aa - bb) % _P
        c = (x3 + z3) % _P
        d = (x3 - z3) % _P
        da = d * a % _P
        cb = c * b % _P
        x3 = (da + cb) ** 2 % _P
        z3 = x1 * ((da - cb) ** 2 % _P) % _P
        x2 = aa * bb % _P
        z2 = e * ((aa + _A24 * e) % _P) % _P
    x2, x3 = _cswap(swap, x2, x3)
    z2, z3 = _cswap(swap, z2, z3)
    return (x2 * pow(z2, _P - 2, _P) % _P).to_bytes(56, "little")


def x448_base(scalar: bytes) -> bytes:
    """The public key for a private scalar: X448(scalar, 5)."""
    return x448(scalar, (5).to_bytes(56, "little"))
