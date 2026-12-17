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
from typing import Dict, Iterator, List, Optional, TextIO, Tuple

from . import sanitize
from .errors import TranslatableError, file_reason
from .i18n import DEFAULT_LANGUAGE, Translator
from .messages import MESSAGES
from .models import MailTarget, is_ip_literal

__all__ = [
    "DEFAULT_MAIL_PORTS",
    "MAIL_SERVICES",
    "TargetError",
    "build_targets",
    "host_problem",
    "name_too_long",
    "parse_ports",
    "parse_target",
    "read_target_file",
    "service_for_port",
    "shown_spec",
]

#: A bare domain is audited on the inbound MX port; ``-p`` overrides this.
DEFAULT_MAIL_PORTS: Tuple[int, ...] = (25,)
_MAX_PORT = 65535

#: The longest a DNS name may be, and each of its labels (RFC 1035 2.3.4).
_MAX_NAME, _MAX_LABEL = 253, 63

#: How much of a refused specification an error quotes: a line of 100 000 characters is
#: named by its start, not copied whole into every report.
_QUOTED = 40

#: The fallback renderer of a refusal (``str(exc)``): the catalogue in the default language.
_ENGLISH = Translator(DEFAULT_LANGUAGE, MESSAGES)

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
    4190: ("managesieve", False),  # ManageSieve (RFC 5804), STARTTLS
}


class TargetError(TranslatableError, ValueError):
    """Raised when a target specification cannot be understood.

    It carries a catalogue key and its arguments rather than a finished sentence,
    so the command line, the web front end and a third-party caller each render it
    the way they need to (see :mod:`~.errors`). It stays a :class:`ValueError` so
    callers that only ever caught that keep working.

    The key says only WHY (``invalid host name``); ``spec`` is the specification that
    was refused, quoted in front of it in one shape every tool of the family shares --
    ``'X' is not a valid target (why)`` -- and ``source`` is where it came from --
    ``inventory.txt:7``, say -- when it came from a file. Both are data, not prose, so
    neither is in the catalogue entry of the reason.
    """

    #: The file and line the refused specification came from, if it came from one.
    source: Optional[str] = None
    #: The specification refused, as it was given (``None`` for a refusal of ``-p``).
    spec: Optional[str] = None

    def at(self, source: str) -> TargetError:
        """Record where the refused specification was read from, and return self."""
        self.source = source
        return self

    def of(self, spec: str) -> TargetError:
        """Record the specification that was refused, and return self."""
        self.spec = spec
        return self

    def reason(self, t: Translator) -> str:
        """Why the specification was refused, alone (what a report keeps beside it)."""
        return super().localised(t)

    def localised(self, t: Translator) -> str:
        text = self.reason(t)
        if self.spec is not None:
            text = t("err.target.invalid", spec=shown_spec(self.spec), reason=text)
        return f"{self.source}: {text}" if self.source else text

    def __str__(self) -> str:
        return self.localised(_ENGLISH)


#: The escapes a refused specification shows its control characters with: the usual names
#: for the usual three, the code of any other (never the character itself, which a terminal
#: would obey).
_NAMED_ESCAPES = {"\n": "\\n", "\r": "\\r", "\t": "\\t"}


def shown_spec(spec: str) -> str:
    """A refused specification as a message quotes it: whole when short, its first 39
    characters and an ellipsis when it is longer than 40, with every control character
    escaped (``\\x1b``, ``\\n``) -- a line of 100 000 characters, or one carrying a terminal
    escape, is named by its start and read as what it is."""
    text = spec if len(spec) <= _QUOTED else spec[:_QUOTED - 1] + "…"
    return "".join(_NAMED_ESCAPES.get(ch) or sanitize.text(ch) for ch in text)


def name_too_long(name: str) -> bool:
    """Whether ``name`` is longer than any DNS name, or has a label longer than any label."""
    return len(name.rstrip(".")) > _MAX_NAME or any(
        len(part) > _MAX_LABEL for part in name.split("."))


def service_for_port(port: int) -> Tuple[str, bool]:
    """The ``(protocol, implicit_tls)`` for a port; SMTP + STARTTLS for an unknown one.

    An unrecognised port is assumed to speak SMTP and to begin in the clear, which
    is the safe assumption to probe with (try STARTTLS, fall back to reporting
    cleartext) rather than opening a TLS handshake into a plaintext greeting.
    """
    return MAIL_SERVICES.get(port, ("smtp", False))


def parse_ports(text: str) -> List[int]:
    """Parse a ``-p`` value such as ``25,465,587`` into a list of port numbers, each once (in
    the order first given): a repeated port is the same service, and probing it twice gave
    duplicate endpoints and duplicate OpenMetrics series."""
    ports: List[int] = []
    for piece in text.split(","):
        token = piece.strip()
        if not token:
            continue
        try:
            port = _parse_port(token)
        except TargetError as exc:
            # the list as it was given, then what is wrong with it
            raise TargetError("err.target.bad_port_list", text=shown_spec(text),
                              reason=exc) from exc
        if port not in ports:
            ports.append(port)
    if not ports:
        raise TargetError("err.target.no_ports", text=shown_spec(text))
    return ports


def parse_target(
    spec: str,
    ports: Sequence[int] = (),
    label: Optional[str] = None,
    source: Optional[str] = None,
) -> MailTarget:
    """Turn one specification string into a single :class:`~.models.MailTarget`; one that
    cannot be understood raises :class:`TargetError` carrying ``spec`` and why."""
    try:
        host, port = _parse_spec(spec)
        problem = host_problem(host)
        if problem is not None:
            raise TargetError(problem)
    except TargetError as exc:
        raise exc.of(spec) from None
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


def host_problem(host: str) -> Optional[str]:
    """Why ``host`` names no machine, as a catalogue key, or ``None`` when it may.

    An address literal always may. A name may not be empty, hold an empty label (``a..b``,
    ``.a``; one final dot is the root, and fine), hold a blank or a control character, or be
    longer than any DNS name (R21-03: it reached the TLS SNI encoder and ended in its
    traceback); such a name used to be scanned, and fail in every MX, SRV and TXT lookup
    (R23-mail-09). Dotted labels that are all digits are a malformed address (leading zeros
    like ``010.0.0.1``, or an abbreviated form like ``127.1``), never a real domain: treated
    as one, the audit would run a pointless MX lookup and never probe the host meant. The same
    check holds the targets of a stored report (:mod:`.compare`)."""
    if is_ip_literal(host):
        return None
    name = host[:-1] if host.endswith(".") else host
    labels = name.split(".")
    if not name or not all(labels) or name_too_long(host) or any(
            character.isspace() or sanitize.text(character) != character
            for character in name):
        return "err.target.bad_name"
    if all(label.isdigit() for label in labels):
        return "err.target.not_an_ip"
    return None


def _parse_spec(spec: str) -> Tuple[str, Optional[int]]:
    """Split a specification into a host and an optional port."""
    text = spec.strip()
    if not text:
        raise TargetError("err.target.empty")

    # An email address is a natural way to name a domain: the local part is dropped
    # and the domain is what gets audited.
    if "@" in text:
        _local, _, text = text.rpartition("@")

    host, port = _split_host_port(text)

    if not host:
        raise TargetError("err.target.missing_host")
    return host, port


def _split_host_port(text: str) -> Tuple[str, Optional[int]]:
    """Split a ``host[:port]`` string, coping with IPv6 literals."""
    if text.startswith("["):
        closing = text.find("]")
        if closing < 0:
            raise TargetError("err.target.unbalanced_bracket")
        host = text[1:closing]
        remainder = text[closing + 1 :]
        if not remainder:
            return host, None
        if not remainder.startswith(":"):
            raise TargetError("err.target.text_after_bracket")
        return host, _parse_port(remainder[1:])

    # More than one colon means a bare IPv6 literal (a port would be ambiguous with a group) --
    # but only when it truly parses as one. A typo like "host:25:587" is a malformed spec, not a
    # host with a nonsense name to be handed to MX discovery, so reject it with a clear error.
    if text.count(":") > 1:
        if not is_ip_literal(text):
            raise TargetError("err.target.too_many_colons")
        return text, None

    if ":" in text:
        host, _, port_text = text.partition(":")
        return host, _parse_port(port_text)

    return text, None


def _parse_port(text: str) -> int:
    port_text = text.strip()
    if not port_text:
        raise TargetError("err.target.missing_port")
    # Deliberately not str.isdigit(): that accepts superscripts and other
    # Unicode digits, which either crash int() or silently parse as a different
    # number than the one that was typed.
    if not all(character in "0123456789" for character in port_text):
        raise TargetError("err.target.invalid_port")
    # thousands of digits are out of range too, said before int() refuses to read them
    # with a traceback (R21-02)
    if len(port_text.lstrip("0")) > len(str(_MAX_PORT)) or not 1 <= int(port_text) <= _MAX_PORT:
        raise TargetError("err.target.port_out_of_range")
    return int(port_text)


def read_target_file(
    path: Path,
    ports: Sequence[int] = (),
) -> Tuple[List[MailTarget], List[TargetError]]:
    """Read a target list file, returning ``(targets, errors)``.

    A single malformed line does not abort the run: the error is collected and
    reported so a long inventory can still be scanned. The errors come back as
    the refusals themselves, each tagged with the line it came from, so the
    caller renders them in the language it is speaking.
    """
    targets: List[MailTarget] = []
    errors: List[TargetError] = []

    handle: TextIO
    if str(path) == "-":
        handle = sys.stdin
        display_name = "<stdin>"
        close_handle = False
    else:
        try:
            handle = path.open("r", encoding="utf-8")
        except OSError as exc:
            raise TargetError("err.target.cannot_read_file", path=path,
                              exc=file_reason(exc)) from exc
        display_name = str(path)
        close_handle = True

    try:
        for number, raw_line in _lines(handle, path):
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
                errors.append(exc.at(source))
    finally:
        if close_handle:
            handle.close()

    return targets, errors


def _lines(handle: TextIO, path: Path) -> Iterator[Tuple[int, str]]:
    """The numbered lines of a target file; one that is not UTF-8 is refused as such, the way
    a file that cannot be opened is, never with the decoder's traceback (R19-02)."""
    try:
        yield from enumerate(handle, start=1)
    except UnicodeDecodeError as exc:
        raise TargetError("err.target.cannot_read_file", path=path,
                          exc=file_reason(exc)) from exc


def build_targets(
    specs: Sequence[str],
    files: Iterable[Path] = (),
    ports: Sequence[int] = (),
) -> Tuple[List[MailTarget], List[TargetError]]:
    """Collect targets from command line arguments and files.

    Duplicates -- the same host, the same discovery mode and the same ports -- are
    removed, keeping the first occurrence so its label and source survive.
    """
    targets: List[MailTarget] = []
    errors: List[TargetError] = []

    for spec in specs:
        try:
            targets.append(parse_target(spec, ports=ports, source="command line"))
        except TargetError as exc:
            errors.append(exc)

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
