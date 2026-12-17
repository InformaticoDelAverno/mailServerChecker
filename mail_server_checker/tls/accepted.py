"""The TLS 1.0-1.2 cipher suites a probe offers: what the enumeration measured the server to
accept, first -- never a fixed list of its own.

A probe that offers a fixed list misses a server that takes nothing of it: Camellia, ARIA or
AES-CCM next to a modern suite went unenumerated (R10-02), a DHE group negotiated only with
them unmeasured (R11-01), the cipher preference undetermined with one suite of the list
(R11-03). So every probe builds its offer here: the suites the enumeration accepted (in a
service's scan, set with :func:`record`), then every other suite this tool knows of -- the
catalogue and the ones outside it -- so a probe outside a scan, or of a version the enumeration
lost, still offers everything. ``tests/test_round11.py`` fails if a probe keeps a list of its
own.
"""

from __future__ import annotations

import contextlib
import threading
from typing import Callable, Iterator, List, Sequence

from .constants import FALLBACK_CIPHER_SUITES, LEGACY_CIPHER_SUITES, SIGNATURE_SCHEMES

#: Every TLS 1.0-1.2 suite this tool knows of: the enumeration's catalogue, then the rest.
KNOWN = {**LEGACY_CIPHER_SUITES, **FALLBACK_CIPHER_SUITES}
#: The signature schemes a probe that only reads the server's flight offers: every one the
#: enumeration's hello offers, DSA included -- an accepted DHE-DSS suite offered first with no
#: DSA scheme next to it ends the handshake (R11).
SIGNATURE_SCHEMES_OFFERED = list(SIGNATURE_SCHEMES)

_ACCEPTED = threading.local()


@contextlib.contextmanager
def scope() -> Iterator[None]:
    """A scope -- one service's scan -- in which :func:`record` may set what was accepted."""
    previous = getattr(_ACCEPTED, "codes", None)
    _ACCEPTED.codes = None
    try:
        yield
    finally:
        _ACCEPTED.codes = previous


def record(codes: Sequence[int]) -> None:
    """The TLS 1.0-1.2 suites the enumeration measured the service to accept."""
    _ACCEPTED.codes = list(codes)


def accepted() -> List[int]:
    """What :func:`record` set in this scope (empty outside one)."""
    return list(getattr(_ACCEPTED, "codes", None) or [])


def suites(keep: Callable[[str], bool] = lambda name: True) -> List[int]:
    """The offer of a probe: the accepted suites whose name ``keep`` takes, then every other
    known suite it takes."""
    first = [code for code in accepted() if keep(KNOWN.get(code, ""))]
    return first + [code for code, name in KNOWN.items() if keep(name) and code not in first]
