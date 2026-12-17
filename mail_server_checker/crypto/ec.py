"""Short-Weierstrass elliptic curves over a prime field, for ECDSA verification and ECDHE.

The NIST curves that ECDSA certificates use (P-256, P-384, P-521) and the Brainpool ones a
TLS 1.2 server may insist on (RFC 7027), with just the two operations a signature check or
a key exchange needs: point addition and scalar multiplication. Nothing here is
constant-time: a scanner verifies public signatures and guards no secret.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Dict, Optional, Tuple

Point = Optional[Tuple[int, int]]  # None is the point at infinity


@dataclass(frozen=True)
class Curve:
    """A prime curve ``y^2 = x^3 + ax + b (mod p)`` with base point ``G``; ``a`` is -3 for
    every NIST curve."""

    name: str
    p: int
    b: int
    gx: int
    gy: int
    n: int
    a: int = -3

    @property
    def g(self) -> Tuple[int, int]:
        return (self.gx, self.gy)


def add(curve: Curve, point_a: Point, point_b: Point) -> Point:
    """The elliptic-curve group addition of two points."""
    if point_a is None:
        return point_b
    if point_b is None:
        return point_a
    p = curve.p
    x1, y1 = point_a
    x2, y2 = point_b
    if x1 == x2 and (y1 + y2) % p == 0:
        return None  # P + (-P) is the point at infinity
    if point_a == point_b:
        slope = (3 * x1 * x1 + curve.a) * pow(2 * y1, -1, p) % p
    else:
        slope = (y2 - y1) * pow((x2 - x1) % p, -1, p) % p
    x3 = (slope * slope - x1 - x2) % p
    y3 = (slope * (x1 - x3) - y1) % p
    return (x3, y3)


def scalar_mul(curve: Curve, scalar: int, point: Point) -> Point:
    """Multiply ``point`` by ``scalar`` by double-and-add."""
    result: Point = None
    addend = point
    while scalar:
        if scalar & 1:
            result = add(curve, result, addend)
        addend = add(curve, addend, addend)
        scalar >>= 1
    return result


def on_curve(curve: Curve, point: Point) -> bool:
    """Whether ``point`` satisfies the curve equation (rejects invalid keys)."""
    if point is None:
        return False
    x, y = point
    return (y * y - (x * x * x + curve.a * x + curve.b)) % curve.p == 0


P256 = Curve(
    name="P-256",
    p=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
    b=0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
    gx=0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    gy=0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
    n=0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
)
P384 = Curve(
    name="P-384",
    p=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF,
    b=0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF,
    gx=0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
    gy=0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F,
    n=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973,
)

P521 = Curve(
    name="P-521",
    p=0x1FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF,
    b=0x51953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00,
    gx=0xC6858E06B70404E9CD9E3ECB662395B4429C648139053FB521F828AF606B4D3DBAA14B5E77EFE75928FE1DC127A2FFA8DE3348B3C1856A429BF97E7E31C2E5BD66,
    gy=0x11839296A789A3BC0045C8A5FB42C7D1BD998F54449579B446817AFBD17273E662C97EE72995EF42640C550B9013FAD0761353C7086A272C24088BE94769FD16650,
    n=0x1FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409,
)
# The Brainpool curves of RFC 5639 (TLS 1.2 codes 26-28, RFC 7027), values as OpenSSL prints
# them (`openssl ecparam -name brainpoolP256r1 -param_enc explicit -text`).
BRAINPOOL_P256R1 = Curve(
    name="brainpoolP256r1",
    p=0xA9FB57DBA1EEA9BC3E660A909D838D726E3BF623D52620282013481D1F6E5377,
    a=0x7D5A0975FC2C3057EEF67530417AFFE7FB8055C126DC5C6CE94A4B44F330B5D9,
    b=0x26DC5C6CE94A4B44F330B5D9BBD77CBF958416295CF7E1CE6BCCDC18FF8C07B6,
    gx=0x8BD2AEB9CB7E57CB2C4B482FFC81B7AFB9DE27E1E3BD23C23A4453BD9ACE3262,
    gy=0x547EF835C3DAC4FD97F8461A14611DC9C27745132DED8E545C1D54C72F046997,
    n=0xA9FB57DBA1EEA9BC3E660A909D838D718C397AA3B561A6F7901E0E82974856A7,
)
BRAINPOOL_P384R1 = Curve(
    name="brainpoolP384r1",
    p=0x8CB91E82A3386D280F5D6F7E50E641DF152F7109ED5456B412B1DA197FB71123ACD3A729901D1A71874700133107EC53,
    a=0x7BC382C63D8C150C3C72080ACE05AFA0C2BEA28E4FB22787139165EFBA91F90F8AA5814A503AD4EB04A8C7DD22CE2826,
    b=0x4A8C7DD22CE28268B39B55416F0447C2FB77DE107DCD2A62E880EA53EEB62D57CB4390295DBC9943AB78696FA504C11,
    gx=0x1D1C64F068CF45FFA2A63A81B7C13F6B8847A3E77EF14FE3DB7FCAFE0CBD10E8E826E03436D646AAEF87B2E247D4AF1E,
    gy=0x8ABE1D7520F9C2A45CB1EB8E95CFD55262B70B29FEEC5864E19C054FF99129280E4646217791811142820341263C5315,
    n=0x8CB91E82A3386D280F5D6F7E50E641DF152F7109ED5456B31F166E6CAC0425A7CF3AB6AF6B7FC3103B883202E9046565,
)
BRAINPOOL_P512R1 = Curve(
    name="brainpoolP512r1",
    p=0xAADD9DB8DBE9C48B3FD4E6AE33C9FC07CB308DB3B3C9D20ED6639CCA703308717D4D9B009BC66842AECDA12AE6A380E62881FF2F2D82C68528AA6056583A48F3,
    a=0x7830A3318B603B89E2327145AC234CC594CBDD8D3DF91610A83441CAEA9863BC2DED5D5AA8253AA10A2EF1C98B9AC8B57F1117A72BF2C7B9E7C1AC4D77FC94CA,
    b=0x3DF91610A83441CAEA9863BC2DED5D5AA8253AA10A2EF1C98B9AC8B57F1117A72BF2C7B9E7C1AC4D77FC94CADC083E67984050B75EBAE5DD2809BD638016F723,
    gx=0x81AEE4BDD82ED9645A21322E9C4C6A9385ED9F70B5D916C1B43B62EEF4D0098EFF3B1F78E2D0D48D50D1687B93B97D5F7C6D5047406A5E688B352209BCB9F822,
    gy=0x7DDE385D566332ECC0EABFA9CF7822FDF209F70024A57B1AA000C55B881F8111B2DCDE494A5F485E5BCA4BD88A2763AED1CA2B2FA8F0540678CD1E0F3AD80892,
    n=0xAADD9DB8DBE9C48B3FD4E6AE33C9FC07CB308DB3B3C9D20ED6639CCA70330870553E5C414CA92619418661197FAC10471DB1D381085DDADDB58796829CA90069,
)

#: The named curves, keyed by their SubjectPublicKeyInfo OID.
CURVES_BY_OID: Dict[str, Curve] = {
    "1.2.840.10045.3.1.7": P256,  # prime256v1 / secp256r1
    "1.3.132.0.34": P384,  # secp384r1
}


# --- Ephemeral ECDHE, for the TLS 1.3 probe's key_share ----------------------- #
# These generate a throwaway key for one probe handshake. Like the rest of this module they are
# not constant-time -- the scanner's ephemeral private protects nothing -- which is fine here.


def byte_length(curve: Curve) -> int:
    """The fixed width, in bytes, of a coordinate on ``curve`` (32 for P-256, 48 for P-384)."""
    return (curve.p.bit_length() + 7) // 8


def generate_keypair(curve: Curve) -> Tuple[int, Tuple[int, int]]:
    """An ephemeral private scalar in ``[1, n)`` and its public point ``d*G``."""
    scalar = int.from_bytes(os.urandom(byte_length(curve) + 8), "big") % (curve.n - 1) + 1
    point = scalar_mul(curve, scalar, curve.g)
    assert point is not None  # d in [1, n) times the generator is never the point at infinity
    return scalar, point


def encode_public(curve: Curve, point: Tuple[int, int]) -> bytes:
    """The uncompressed SEC1 encoding ``0x04 || X || Y`` -- the TLS key_share form (RFC 8446)."""
    size = byte_length(curve)
    return b"\x04" + point[0].to_bytes(size, "big") + point[1].to_bytes(size, "big")


def ecdh_shared(curve: Curve, scalar: int, peer_public: bytes) -> Optional[bytes]:
    """The ECDHE shared secret -- the X coordinate of ``scalar * peer`` (RFC 8446 7.4.2) -- from
    our ``scalar`` and the peer's uncompressed point, or ``None`` if that point is malformed or
    off the curve (an invalid-curve-attack defence, though a scanner guards no secret)."""
    size = byte_length(curve)
    if len(peer_public) != 1 + 2 * size or peer_public[0] != 0x04:
        return None
    peer = (int.from_bytes(peer_public[1:1 + size], "big"),
            int.from_bytes(peer_public[1 + size:], "big"))
    if not on_curve(curve, peer):
        return None
    shared = scalar_mul(curve, scalar, peer)
    if shared is None:
        return None  # the peer sent a low-order point; no usable secret
    return shared[0].to_bytes(size, "big")
