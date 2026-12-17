"""The mail software a greeting names, with its version and distribution package revision.

A greeting is the only place a mail service says what it runs: ``220 mx ESMTP Exim 4.96``,
``220 mx ESMTP Sendmail 8.17.1.9/8.17.1.9/Debian-2+deb12u2``, ``* OK ... Cyrus IMAP
3.6.1-Debian-3.6.1-4+deb12u5 server ready``. The version-based vulnerability rules
(:mod:`vulnerabilities`) need three things from it: the product, its upstream version, and --
when the greeting carries one -- the distribution package revision, because distributions
backport security fixes without changing the upstream number. A greeting that names a product
without a version (``ESMTP Postfix (Debian/GNU)``, ``Dovecot ready.``) gives nothing to match,
and that is the honest answer: no version, no version-based verdict.

:func:`compare_versions` orders upstream versions numerically; :func:`compare_debian` is the
dpkg ordering (Debian Policy 5.6.12), which is what a distribution's "fixed in" version means.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List, Optional, Tuple

__all__ = ["Software", "compare_debian", "compare_versions", "parse_greeting"]

_VERSION = r"(\d+(?:\.\d+)+)"

#: Each recognised product: (name, pattern). The pattern's first group is the upstream
#: version; an optional ``dist`` group the distribution and ``rev`` group the package
#: revision. Only products whose greeting carries a version are listed.
_PRODUCTS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("Exim", re.compile(r"\bExim " + _VERSION + r"(?:\s+(?P<dist>Debian|Ubuntu)\b)?")),
    ("Postfix", re.compile(r"\bPostfix " + _VERSION + r"\b")),
    ("Sendmail", re.compile(
        r"\bSendmail " + _VERSION
        + r"(?:/[\d.]+)?(?:/(?P<dist>Debian|Ubuntu)-(?P<rev>[\w.+~]+))?")),
    ("Cyrus IMAP", re.compile(
        r"\bCyrus (?:IMAP|POP3)[^\d\r\n]{0,20}v?" + _VERSION
        + r"(?:-(?P<dist>Debian|Ubuntu)-(?:[\d.]+-)?(?P<rev>[\w.+~]+))?")),
)

#: A Debian security or point-release revision: ``+deb12u5`` is the fifth update for
#: Debian 12. It names the release a package was built for, which is what the
#: distribution's fixed-version table is keyed on.
_DEBIAN_RELEASE = re.compile(r"\+deb(\d{1,3})u\d+")


@dataclass(frozen=True)
class Software:
    """What a greeting says the service runs."""

    product: str
    version: str
    """The upstream version (``4.96``)."""
    distribution: str = ""
    """``Debian``/``Ubuntu`` when the greeting names one, else empty."""
    revision: str = ""
    """The distribution package revision (``2+deb12u2``) when the greeting carries it."""

    @property
    def release(self) -> str:
        """The distribution release the revision was built for (``debian12``), or empty."""
        match = _DEBIAN_RELEASE.search(self.revision)
        return f"debian{int(match.group(1))}" if match else ""

    @property
    def package_version(self) -> str:
        """The full package version a distribution's tracker compares (``8.17.1.9-2+deb12u2``)."""
        return f"{self.version}-{self.revision}" if self.revision else self.version

    def describe(self) -> str:
        """The software as evidence: product, version and, when known, the package revision."""
        text = f"{self.product} {self.version}"
        if self.revision:
            text += f" ({self.distribution} {self.package_version})"
        elif self.distribution:
            text += f" ({self.distribution})"
        return text


def parse_greeting(greeting: str) -> Optional[Software]:
    """The software a greeting names with a version, or ``None`` when it names none."""
    for product, pattern in _PRODUCTS:
        match = pattern.search(greeting or "")
        if match:
            groups = match.groupdict()
            return Software(product=product, version=match.group(1),
                            distribution=groups.get("dist") or "",
                            revision=groups.get("rev") or "")
    return None


def _numbers(version: str) -> List[int]:
    return [int(part) for part in re.findall(r"\d+", version)]


def compare_versions(first: str, second: str) -> int:
    """-1, 0 or 1 as the upstream version ``first`` is older, equal or newer than ``second``;
    missing trailing components count as 0 (``4.92`` == ``4.92.0``)."""
    a, b = _numbers(first), _numbers(second)
    width = max(len(a), len(b))
    a += [0] * (width - len(a))
    b += [0] * (width - len(b))
    return (a > b) - (a < b)


def _order(char: str) -> int:
    """dpkg's weight of one non-digit character: ``~`` sorts before everything, even the end."""
    if char == "~":
        return -1
    if char.isalpha():
        return ord(char)
    return ord(char) + 256


def _verrevcmp(first: str, second: str) -> int:
    """dpkg's comparison of one version or revision part (lib/dpkg/version.c ``verrevcmp``)."""
    i = j = 0
    while i < len(first) or j < len(second):
        diff = 0
        while (i < len(first) and not first[i].isdigit()) or (
                j < len(second) and not second[j].isdigit()):
            ac = _order(first[i]) if i < len(first) and not first[i].isdigit() else 0
            bc = _order(second[j]) if j < len(second) and not second[j].isdigit() else 0
            if ac != bc:
                return (ac > bc) - (ac < bc)
            i += 1
            j += 1
        while i < len(first) and first[i] == "0":
            i += 1
        while j < len(second) and second[j] == "0":
            j += 1
        while i < len(first) and first[i].isdigit() and j < len(second) and second[j].isdigit():
            if not diff:
                diff = (first[i] > second[j]) - (first[i] < second[j])
            i += 1
            j += 1
        if i < len(first) and first[i].isdigit():
            return 1
        if j < len(second) and second[j].isdigit():
            return -1
        if diff:
            return diff
    return 0


def compare_debian(first: str, second: str) -> int:
    """-1, 0 or 1 by the dpkg ordering of two ``upstream-revision`` package versions."""
    a_up, _, a_rev = first.rpartition("-") if "-" in first else (first, "", "")
    b_up, _, b_rev = second.rpartition("-") if "-" in second else (second, "", "")
    return _verrevcmp(a_up, b_up) or _verrevcmp(a_rev, b_rev)
