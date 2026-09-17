"""Parsing of the target specifications accepted on the command line.

A mail target is usually a **domain** -- the tool discovers its MX hosts and
evaluates the policy it publishes (SPF, DKIM, DMARC, MTA-STS, TLS-RPT). It can
also be a specific **host** pinned to a port, to probe one service directly.

Supported forms::

    example.com                 # a domain: discover its MX hosts and policy
    admin@example.com           # an email address: the domain part is used
    example.com:25              # a pinned endpoint: this host, this port, no MX
    mx1.example.com:587         # submission on a named host
    192.0.2.10                  # a bare address: probed directly (no domain policy)
    192.0.2.10:465
    [2001:db8::1]:25            # IPv6 with an explicit port
    2001:db8::1                 # bare IPv6, default mail port

A name given without a port is a domain: the scanner resolves its MX and probes
each exchanger on ``ports`` (from ``-p``, default port 25). A name that pins a
port, and any address literal, is probed directly. Files use one target per line;
``#`` starts a comment, and anything after the first whitespace-separated token
becomes the target's label.
"""

from __future__ import annotations

import sys
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Dict, List, Optional, TextIO, Tuple

from .models import MailTarget, is_ip_literal

__all__ = [
    "DEFAULT_MAIL_PORTS",
    "MAIL_SERVICES",
    "TargetError",
    "build_targets",
    "parse_ports",
    "parse_target",
    "read_target_file",
    "service_for_port",
]

#: A bare domain is audited on the inbound MX port; ``-p`` overrides this.
DEFAULT_MAIL_PORTS: Tuple[int, ...] = (25,)
_MAX_PORT = 65535

#: The well-known mail ports, each mapped to ``(protocol, implicit_tls)``. Implicit
#: TLS (465/993/995, RFC 8314) wraps the whole session; the others begin in the
#: clear and upgrade with STARTTLS (SMTP RFC 3207, IMAP/POP3 RFC 2595).
MAIL_SERVICES: Dict[int, Tuple[str, bool]] = {
    25: ("smtp", False),  # MTA-to-MTA relay, opportunistic STARTTLS
    587: ("smtp", False),  # message submission, STARTTLS (RFC 6409)
    465: ("smtp", True),  # submission over implicit TLS (RFC 8314)
    143: ("imap", False),  # IMAP, STARTTLS
    993: ("imap", True),  # IMAP over implicit TLS
    110: ("pop3", False),  # POP3, STARTTLS
    995: ("pop3", True),  # POP3 over implicit TLS
}


class TargetError(ValueError):
    """Raised when a target specification cannot be understood."""


def service_for_port(port: int) -> Tuple[str, bool]:
    """The ``(protocol, implicit_tls)`` for a port; SMTP + STARTTLS for an unknown one.

    An unrecognised port is assumed to speak SMTP and to begin in the clear, which
    is the safe assumption to probe with (try STARTTLS, fall back to reporting
    cleartext) rather than opening a TLS handshake into a plaintext greeting.
    """
    return MAIL_SERVICES.get(port, ("smtp", False))


def parse_ports(text: str) -> List[int]:
    """Parse a ``-p`` value such as ``25,465,587`` into a list of port numbers."""
    ports: List[int] = []
    for piece in text.split(","):
        token = piece.strip()
        if not token:
            continue
        ports.append(_parse_port(token, text))
    if not ports:
        raise TargetError(f"no port numbers in '{text}'")
    return ports


def parse_target(
    spec: str,
    ports: Sequence[int] = (),
    label: Optional[str] = None,
    source: Optional[str] = None,
) -> MailTarget:
    """Turn one specification string into a single :class:`~.models.MailTarget`."""
    host, port = _parse_spec(spec)
    if not is_ip_literal(host) and host.split(".") and all(
        label.isdigit() for label in host.split(".")
    ):
        # All-numeric dotted labels are a malformed IP (leading zeros like 010.0.0.1, or an
        # abbreviated form like 127.1), never a real domain -- treating it as one would run a
        # pointless MX/policy audit and silently never probe the host the user meant.
        raise TargetError(f"'{host}' is not a valid IP address")
    discover_mx = port is None and not is_ip_literal(host)
    if port is not None:
        chosen: Tuple[int, ...] = (port,)
    elif ports:
        chosen = tuple(ports)
    else:
        chosen = DEFAULT_MAIL_PORTS
    return MailTarget(
        raw=spec.strip(),
        host=host,
        discover_mx=discover_mx,
        ports=chosen,
        label=label,
        source=source,
    )


def _parse_spec(spec: str) -> Tuple[str, Optional[int]]:
    """Split a specification into a host and an optional port."""
    text = spec.strip()
    if not text:
        raise TargetError("empty target")

    # An email address is a natural way to name a domain: the local part is dropped
    # and the domain is what gets audited.
    if "@" in text:
        _local, _, text = text.rpartition("@")
        if not text:
            raise TargetError(f"missing host name in '{spec}'")

    host, port = _split_host_port(text, spec)

    if not host:
        raise TargetError(f"missing host name in '{spec}'")
    if any(character.isspace() for character in host):
        raise TargetError(f"host name contains whitespace: '{spec}'")
    return host, port


def _split_host_port(text: str, spec: str) -> Tuple[str, Optional[int]]:
    """Split a ``host[:port]`` string, coping with IPv6 literals."""
    if text.startswith("["):
        closing = text.find("]")
        if closing < 0:
            raise TargetError(f"unbalanced '[' in '{spec}'")
        host = text[1:closing]
        remainder = text[closing + 1 :]
        if not remainder:
            return host, None
        if not remainder.startswith(":"):
            raise TargetError(f"unexpected text after ']' in '{spec}'")
        return host, _parse_port(remainder[1:], spec)

    # More than one colon means a bare IPv6 literal (a port would be ambiguous with a group) --
    # but only when it truly parses as one. A typo like "host:25:587" is a malformed spec, not a
    # host with a nonsense name to be handed to MX discovery, so reject it with a clear error.
    if text.count(":") > 1:
        if not is_ip_literal(text):
            raise TargetError(f"malformed target '{spec}': too many ':' for a host:port")
        return text, None

    if ":" in text:
        host, _, port_text = text.partition(":")
        return host, _parse_port(port_text, spec)

    return text, None


def _parse_port(text: str, spec: str) -> int:
    port_text = text.strip()
    if not port_text:
        raise TargetError(f"missing port number after ':' in '{spec}'")
    # Deliberately not str.isdigit(): that accepts superscripts and other
    # Unicode digits, which either crash int() or silently parse as a different
    # number than the one that was typed.
    if not all(character in "0123456789" for character in port_text):
        raise TargetError(f"invalid port '{port_text}' in '{spec}'")
    port = int(port_text)
    if not 1 <= port <= _MAX_PORT:
        raise TargetError(f"port out of range in '{spec}': {port}")
    return port


def read_target_file(
    path: Path,
    ports: Sequence[int] = (),
) -> Tuple[List[MailTarget], List[str]]:
    """Read a target list file, returning ``(targets, errors)``.

    A single malformed line does not abort the run: the error is collected and
    reported so a long inventory can still be scanned.
    """
    targets: List[MailTarget] = []
    errors: List[str] = []

    handle: TextIO
    if str(path) == "-":
        handle = sys.stdin
        display_name = "<stdin>"
        close_handle = False
    else:
        try:
            handle = path.open("r", encoding="utf-8")
        except OSError as exc:
            raise TargetError(f"cannot read target file {path}: {exc}") from exc
        display_name = str(path)
        close_handle = True

    try:
        for number, raw_line in enumerate(handle, start=1):
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                continue
            fields = line.split()
            spec = fields[0]
            label = " ".join(fields[1:]) or None
            source = f"{display_name}:{number}"
            try:
                targets.append(parse_target(spec, ports=ports, label=label, source=source))
            except TargetError as exc:
                errors.append(f"{source}: {exc}")
    finally:
        if close_handle:
            handle.close()

    return targets, errors


def build_targets(
    specs: Sequence[str],
    files: Iterable[Path] = (),
    ports: Sequence[int] = (),
) -> Tuple[List[MailTarget], List[str]]:
    """Collect targets from command line arguments and files.

    Duplicates -- the same host, the same discovery mode and the same ports -- are
    removed, keeping the first occurrence so its label and source survive.
    """
    targets: List[MailTarget] = []
    errors: List[str] = []

    for spec in specs:
        try:
            targets.append(parse_target(spec, ports=ports, source="command line"))
        except TargetError as exc:
            errors.append(str(exc))

    for path in files:
        file_targets, file_errors = read_target_file(path, ports=ports)
        targets.extend(file_targets)
        errors.extend(file_errors)

    seen = set()
    unique: List[MailTarget] = []
    for target in targets:
        key = (target.host.lower(), target.discover_mx, target.ports)
        if key in seen:
            continue
        seen.add(key)
        unique.append(target)

    return unique, errors
