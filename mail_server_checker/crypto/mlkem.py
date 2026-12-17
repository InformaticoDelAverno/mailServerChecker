"""ML-KEM-1024 (FIPS 203), the key-encapsulation mechanism CNSA 2.0 requires in TLS 1.3.

Enough for the TLS client side and its own tests: key generation, encapsulation and
decapsulation of the ML-KEM-1024 parameter set (k = 4, eta1 = eta2 = 2, du = 11, dv = 5),
written from the algorithms of FIPS 203 (numbered as there). A server that accepts only
ML-KEM-1024 (CNSA 2.0, draft-becker-cnsa2-tls-profile-06 7.2) completes no handshake with a
classical client, so without this its certificate could not even be read.

Like the rest of ``crypto``, it is a measurement tool's implementation: correct, checked
against the reference behaviour, and not constant-time -- it only ever handles the ephemeral
keys of a probe.
"""

from __future__ import annotations

import hashlib
import os
from typing import List, Optional, Tuple

__all__ = [
    "CIPHERTEXT_BYTES", "ENCAPSULATION_KEY_BYTES", "decapsulate", "encapsulate", "keygen",
]

_N = 256
_Q = 3329
_K = 4
_ETA1 = 2
_ETA2 = 2
_DU = 11
_DV = 5

ENCAPSULATION_KEY_BYTES = 384 * _K + 32  # 1568
CIPHERTEXT_BYTES = 32 * (_DU * _K + _DV)  # 1568

Poly = List[int]


def _bitrev7(value: int) -> int:
    return int(f"{value:07b}"[::-1], 2)


#: zeta^BitRev7(i) mod q for the NTT, and zeta^(2 BitRev7(i) + 1) for the base-case products
#: (FIPS 203 4.3, appendix A), with zeta = 17.
_ZETAS = [pow(17, _bitrev7(i), _Q) for i in range(128)]
_GAMMAS = [pow(17, 2 * _bitrev7(i) + 1, _Q) for i in range(128)]


# --- Hash functions (FIPS 203 4.1) ------------------------------------------------------- #


def _h(data: bytes) -> bytes:
    return hashlib.sha3_256(data).digest()


def _j(data: bytes) -> bytes:
    return hashlib.shake_256(data).digest(32)


def _g(data: bytes) -> Tuple[bytes, bytes]:
    digest = hashlib.sha3_512(data).digest()
    return digest[:32], digest[32:]


def _prf(eta: int, seed: bytes, counter: int) -> bytes:
    return hashlib.shake_256(seed + bytes([counter])).digest(64 * eta)


# --- Encoding (algorithms 3 to 6) and compression (4.2.1) --------------------------------- #


def _byte_encode(poly: Poly, d: int) -> bytes:
    """Algorithm 5: 256 integers of ``d`` bits each, little-endian bit order."""
    value = 0
    for index, coefficient in enumerate(poly):
        value |= coefficient << (index * d)
    return value.to_bytes(32 * d, "little")


def _byte_decode(data: bytes, d: int) -> Poly:
    """Algorithm 6 (mod q for d = 12: FIPS 203 reduces a decoded encapsulation key)."""
    value = int.from_bytes(data, "little")
    mask = (1 << d) - 1
    modulus = _Q if d == 12 else 1 << d
    return [((value >> (index * d)) & mask) % modulus for index in range(_N)]


def _compress(poly: Poly, d: int) -> Poly:
    return [((coefficient << d) + _Q // 2) // _Q % (1 << d) for coefficient in poly]


def _decompress(poly: Poly, d: int) -> Poly:
    return [(coefficient * _Q + (1 << (d - 1))) >> d for coefficient in poly]


# --- Sampling (algorithms 7 and 8) ------------------------------------------------------- #


def _sample_ntt(seed: bytes) -> Poly:
    """Algorithm 7: a uniform polynomial in NTT form from SHAKE128(seed), by rejection."""
    stream = hashlib.shake_128(seed).digest(840)  # 280 draws: enough with overwhelming odds
    coefficients: Poly = []
    position = 0
    while len(coefficients) < _N:
        if position + 3 > len(stream):
            stream = hashlib.shake_128(seed).digest(len(stream) * 2)
        b0, b1, b2 = stream[position], stream[position + 1], stream[position + 2]
        position += 3
        d1 = b0 + 256 * (b1 % 16)
        d2 = b1 // 16 + 16 * b2
        if d1 < _Q:
            coefficients.append(d1)
        if d2 < _Q and len(coefficients) < _N:
            coefficients.append(d2)
    return coefficients


def _sample_cbd(data: bytes, eta: int) -> Poly:
    """Algorithm 8: the centred binomial distribution of parameter ``eta``."""
    bits = int.from_bytes(data, "little")
    poly: Poly = []
    for index in range(_N):
        base = 2 * index * eta
        x = bin((bits >> base) & ((1 << eta) - 1)).count("1")
        y = bin((bits >> (base + eta)) & ((1 << eta) - 1)).count("1")
        poly.append((x - y) % _Q)
    return poly


# --- The number-theoretic transform (algorithms 9 to 12) --------------------------------- #


def _ntt(poly: Poly) -> Poly:
    f = list(poly)
    i = 1
    length = 128
    while length >= 2:
        for start in range(0, _N, 2 * length):
            zeta = _ZETAS[i]
            i += 1
            for j in range(start, start + length):
                t = zeta * f[j + length] % _Q
                f[j + length] = (f[j] - t) % _Q
                f[j] = (f[j] + t) % _Q
        length //= 2
    return f


def _ntt_inverse(poly: Poly) -> Poly:
    f = list(poly)
    i = 127
    length = 2
    while length <= 128:
        for start in range(0, _N, 2 * length):
            zeta = _ZETAS[i]
            i -= 1
            for j in range(start, start + length):
                t = f[j]
                f[j] = (t + f[j + length]) % _Q
                f[j + length] = zeta * (f[j + length] - t) % _Q
        length *= 2
    return [coefficient * 3303 % _Q for coefficient in f]  # 3303 = 128^-1 mod q


def _multiply_ntts(f: Poly, g: Poly) -> Poly:
    h: Poly = [0] * _N
    for i in range(128):
        a0, a1, b0, b1 = f[2 * i], f[2 * i + 1], g[2 * i], g[2 * i + 1]
        h[2 * i] = (a0 * b0 + a1 * b1 * _GAMMAS[i]) % _Q
        h[2 * i + 1] = (a0 * b1 + a1 * b0) % _Q
    return h


def _add(f: Poly, g: Poly) -> Poly:
    return [(a + b) % _Q for a, b in zip(f, g)]


def _sub(f: Poly, g: Poly) -> Poly:
    return [(a - b) % _Q for a, b in zip(f, g)]


def _dot(row: List[Poly], vector: List[Poly]) -> Poly:
    total: Poly = [0] * _N
    for a, b in zip(row, vector):
        total = _add(total, _multiply_ntts(a, b))
    return total


def _matrix(rho: bytes, transpose: bool) -> List[List[Poly]]:
    """Â[i][j] = SampleNTT(rho || j || i) (algorithm 13, line 4), or its transpose."""
    return [[_sample_ntt(rho + (bytes([i, j]) if transpose else bytes([j, i])))
             for j in range(_K)] for i in range(_K)]


# --- K-PKE (algorithms 13 to 15) --------------------------------------------------------- #


def _pke_keygen(d: bytes) -> Tuple[bytes, bytes]:
    rho, sigma = _g(d + bytes([_K]))
    a_hat = _matrix(rho, transpose=False)
    s = [_ntt(_sample_cbd(_prf(_ETA1, sigma, n), _ETA1)) for n in range(_K)]
    e = [_ntt(_sample_cbd(_prf(_ETA1, sigma, _K + n), _ETA1)) for n in range(_K)]
    t = [_add(_dot(a_hat[i], s), e[i]) for i in range(_K)]
    ek = b"".join(_byte_encode(poly, 12) for poly in t) + rho
    dk = b"".join(_byte_encode(poly, 12) for poly in s)
    return ek, dk


def _pke_encrypt(ek: bytes, message: bytes, randomness: bytes) -> bytes:
    t = [_byte_decode(ek[384 * i: 384 * (i + 1)], 12) for i in range(_K)]
    rho = ek[384 * _K:]
    a_hat_t = _matrix(rho, transpose=True)
    y = [_ntt(_sample_cbd(_prf(_ETA1, randomness, n), _ETA1)) for n in range(_K)]
    e1 = [_sample_cbd(_prf(_ETA2, randomness, _K + n), _ETA2) for n in range(_K)]
    e2 = _sample_cbd(_prf(_ETA2, randomness, 2 * _K), _ETA2)
    u = [_add(_ntt_inverse(_dot(a_hat_t[i], y)), e1[i]) for i in range(_K)]
    mu = _decompress(_byte_decode(message, 1), 1)
    v = _add(_add(_ntt_inverse(_dot(t, y)), e2), mu)
    c1 = b"".join(_byte_encode(_compress(poly, _DU), _DU) for poly in u)
    return c1 + _byte_encode(_compress(v, _DV), _DV)


def _pke_decrypt(dk: bytes, ciphertext: bytes) -> bytes:
    split = 32 * _DU * _K
    u = [_decompress(_byte_decode(ciphertext[32 * _DU * i: 32 * _DU * (i + 1)], _DU), _DU)
         for i in range(_K)]
    v = _decompress(_byte_decode(ciphertext[split:], _DV), _DV)
    s = [_byte_decode(dk[384 * i: 384 * (i + 1)], 12) for i in range(_K)]
    w = _sub(v, _ntt_inverse(_dot(s, [_ntt(poly) for poly in u])))
    return _byte_encode(_compress(w, 1), 1)


# --- ML-KEM (algorithms 16 to 21) -------------------------------------------------------- #


def keygen(seed: Optional[bytes] = None) -> Tuple[bytes, bytes]:
    """``(encapsulation key, decapsulation key)``; ``seed`` is ``d || z`` (64 bytes) for a
    deterministic key, random otherwise (algorithms 16 and 19)."""
    seed = seed if seed is not None else os.urandom(64)
    d, z = seed[:32], seed[32:64]
    ek, dk_pke = _pke_keygen(d)
    return ek, dk_pke + ek + _h(ek) + z


def encapsulate(ek: bytes, message: Optional[bytes] = None) -> Tuple[bytes, bytes]:
    """``(shared secret, ciphertext)`` (algorithms 17 and 20)."""
    message = message if message is not None else os.urandom(32)
    shared, randomness = _g(message + _h(ek))
    return shared, _pke_encrypt(ek, message, randomness)


def decapsulate(dk: bytes, ciphertext: bytes) -> bytes:
    """The shared secret of ``ciphertext`` (algorithms 18 and 21), with the implicit
    rejection: a ciphertext that does not re-encrypt to itself yields J(z || c)."""
    if len(ciphertext) != CIPHERTEXT_BYTES:
        raise ValueError("an ML-KEM-1024 ciphertext is 1568 bytes")
    dk_pke = dk[:384 * _K]
    ek = dk[384 * _K: 768 * _K + 32]
    h = dk[768 * _K + 32: 768 * _K + 64]
    z = dk[768 * _K + 64:]
    message = _pke_decrypt(dk_pke, ciphertext)
    shared, randomness = _g(message + h)
    if _pke_encrypt(ek, message, randomness) != ciphertext:
        return _j(z + ciphertext)
    return shared
