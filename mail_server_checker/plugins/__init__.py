"""Detections that need code rather than a data rule.

Most checks are matched declaratively from the policy file. What that cannot
express is a check that has to *compute* something -- factor a modulus, correlate
two observations (a STARTTLS service *and* a domain that does not enforce it),
decide from arithmetic. This is for those. A plugin is one file:

    ID = "EXAMPLE-1"
    NAME = "Something a rule cannot express"
    SEVERITY = "high"
    DESCRIPTION = "What is wrong, and why it matters."
    REMEDIATION = "What to do about it."

    def check(service):
        if service.offers_cipher("TLS_RSA_WITH_RC4_128_SHA"):
            return Detected(evidence=["RC4"])
        return None

Two properties matter more than the convenience. *A plugin cannot change the
grade:* it is handed a :class:`ServerView` of what was observed -- never the
score -- and its result becomes a report item, added after the grade is already
computed. *A broken plugin cannot break the scan:* anything it raises is caught
and reported as a finding that names it. Loading code is loading code, so plugin
directories are explicit, never the working directory, and one writable by
others is refused rather than trusted.

The unit a plugin sees is one **mail service** -- a host on a port (an MX on
:25, a submissions endpoint on :465...) -- with the domain-level policy it belongs
to (SPF/DKIM/DMARC/MTA-STS/TLS-RPT) alongside it, read-only, so a plugin can
correlate the transport with the policy the domain publishes.
"""

from __future__ import annotations

import importlib.util
import os
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional, cast

from ..errors import TranslatableError, file_reason
from ..models import (
    CaaRecord,
    CertificateInfo,
    ClassAssessment,
    DaneInfo,
    DkimKey,
    DomainPolicies,
    EndpointResult,
    MailTargetResult,
    MxRecord,
    Severity,
)
from ..tls.constants import cipher_suite_tags

__all__ = [
    "Detected",
    "FleetView",
    "ForTarget",
    "Plugin",
    "PluginError",
    "ScannedServer",
    "ServerView",
    "Undetermined",
    "builtin_directory",
    "default_plugin_directories",
    "load_plugins",
]

KINDS = ("vulnerability", "check", "fleet")


class PluginError(TranslatableError):
    """A plugin could not be loaded: a catalogue key (``plg.err.*``) and the data that fills
    it, said in the reader's language where the warning is printed (rule 59); ``str()`` is the
    English sentence, for a log that has no language of its own."""


@dataclass
class Detected:
    """Something a plugin found, with the evidence that showed it."""

    evidence: List[str] = field(default_factory=list)
    severity: Optional[str] = None
    note: str = ""


@dataclass
class Undetermined:
    """The plugin could not decide, and says what would settle it."""

    needs: List[str] = field(default_factory=list)


@dataclass
class ServerView:
    """What was observed on one mail service, and nothing that was concluded.

    A plugin can see the STARTTLS stance, the protocols and suites the service
    offered, the certificate it presented, its DANE binding, and -- read-only --
    the domain-level policy the target publishes. It cannot see the score, the
    grade or the verdict, because they are not here. That boundary is the point.
    """

    host: str = ""
    port: int = 0
    protocol: str = ""
    """``smtp``, ``imap`` or ``pop3``."""
    implicit_tls: bool = False
    """True for a TLS-from-the-first-byte port (465/993/995); False for STARTTLS."""
    starttls_advertised: Optional[bool] = None
    starttls_accepted: Optional[bool] = None
    supported_protocols: List[str] = field(default_factory=list)
    offered_ciphers: List[str] = field(default_factory=list)
    key_exchange_groups: List[str] = field(default_factory=list)
    signature_algorithms: List[str] = field(default_factory=list)
    leaf: Optional[CertificateInfo] = None
    dane: Optional[DaneInfo] = None
    caa_records: List[CaaRecord] = field(default_factory=list)
    assessments: List[ClassAssessment] = field(default_factory=list)
    # --- domain context (read-only): the policy the target publishes ---
    domain: str = ""
    discover_mx: bool = False
    mx_records: List[MxRecord] = field(default_factory=list)
    policies: Optional[DomainPolicies] = None

    @classmethod
    def from_endpoint(cls, endpoint: EndpointResult, result: MailTargetResult) -> ServerView:
        return cls(
            host=endpoint.host,
            port=endpoint.port,
            protocol=endpoint.protocol,
            implicit_tls=endpoint.implicit_tls,
            starttls_advertised=endpoint.starttls_advertised,
            starttls_accepted=endpoint.starttls_accepted,
            supported_protocols=[p.id for p in endpoint.protocols if p.supported],
            offered_ciphers=[suite.name for suite in endpoint.cipher_suites],
            key_exchange_groups=[group.name for group in endpoint.groups],
            signature_algorithms=list(endpoint.signature_algorithms),
            leaf=endpoint.certificate.leaf if endpoint.certificate is not None else None,
            dane=endpoint.dane,
            caa_records=list(endpoint.caa.records) if endpoint.caa is not None else [],
            assessments=list(endpoint.classes),
            domain=result.target.host,
            discover_mx=result.target.discover_mx,
            mx_records=list(result.mx_records),
            policies=result.policies,
        )

    def address(self) -> str:
        """The service as the report names it, ``host:port``."""
        return f"{self.host}:{self.port}"

    def supports(self, protocol_id: str) -> bool:
        return protocol_id in self.supported_protocols

    def offers_cipher(self, name: str) -> bool:
        return name in self.offered_ciphers

    def cipher_tags(self, name: str) -> List[str]:
        return cipher_suite_tags(name)

    def certificate(self) -> Optional[CertificateInfo]:
        return self.leaf

    def assessment(self, key: str) -> Optional[ClassAssessment]:
        for assessment in self.assessments:
            if assessment.key == key:
                return assessment
        return None

    def dkim_keys(self) -> List[DkimKey]:
        """The DKIM keys the domain published, or an empty list when none/none-checked."""
        return list(self.policies.dkim) if self.policies is not None else []


@dataclass
class ForTarget:
    """A fleet finding, and which service it is about.

    A fleet check sees every service, so it has to say who each result belongs
    to. ``target`` is the address as the report prints it (``host:port``);
    anything naming a service the scan did not produce is dropped, not invented.
    """

    target: str
    finding: Any


@dataclass
class ScannedServer:
    """One service in a fleet view: what it is called, and what was seen."""

    target: str
    """The address as the report prints it, ``host:port``."""
    label: str = ""
    view: ServerView = field(default_factory=ServerView)
    """Always present, even for a service that could not be reached.

    An unreachable service has an empty view rather than no view, so a fleet
    check that walks the scan sees every service it was asked about. The
    alternative -- dropping the failures -- makes "do all my exchangers present
    the same certificate" answer from whichever ones happened to be up.
    """


@dataclass
class FleetView:
    """Every service in the scan, for a check that needs more than one.

    Holds the same observations as a :class:`ServerView`, one per service, and
    the same boundary applies: no score, no grade, no verdict. A fleet check can
    see that two exchangers present the same certificate; it cannot see, or
    change, what either of them was graded.
    """

    servers: List[ScannedServer] = field(default_factory=list)
    policy: Any = None

    def __iter__(self) -> Iterator[ScannedServer]:
        return iter(self.servers)

    def __len__(self) -> int:
        return len(self.servers)

    def with_certificates(self) -> List[ScannedServer]:
        """The services that actually presented a leaf certificate."""
        return [server for server in self.servers if server.view.leaf is not None]


@dataclass
class Plugin:
    """One loaded detection."""

    id: str
    name: str
    severity: Severity
    description: str = ""
    remediation: str = ""
    references: List[str] = field(default_factory=list)
    kind: str = "vulnerability"
    source: str = ""
    check: Optional[Callable[[ServerView], Any]] = None


def builtin_directory() -> Path:
    return Path(__file__).resolve().parent / "builtin"


def default_plugin_directories() -> List[Path]:
    """Where plugins are looked for. Deliberately not the working directory."""
    directories = [builtin_directory()]
    configured = os.environ.get("MAIL_SERVER_CHECKER_PLUGIN_DIR")
    if configured:
        directories += [Path(part) for part in configured.split(os.pathsep) if part]
    home = Path(os.path.expanduser("~"))
    directories.append(home / ".config" / "mailserverchecker" / "plugins")
    return directories


def _refuse_if_writable_by_others(path: Path) -> Optional[PluginError]:
    """Why loading code from ``path`` would let another user run code as whoever runs the scan,
    or None when it would not -- the rule OpenSSH's ``StrictModes`` applies to ``authorized_keys``.

    The path is resolved first (a symbolic link is judged by what it points to), and then the
    file or directory AND every directory above it, up to ``/``, must belong to this user or to
    root and be writable by nobody else: whoever can write a parent can rename the plugin
    directory away and put their own in its place. The one exception is a root-owned parent
    with the sticky bit (``/tmp``), where nobody can rename what they do not own.
    """
    try:
        real = path.resolve(strict=True)
        chain = [(real, real.stat())] + [(parent, parent.stat()) for parent in real.parents]
    except OSError as exc:
        return PluginError("plg.err.cannot_check", path=path, reason=file_reason(exc))
    uid = os.geteuid() if hasattr(os, "geteuid") else None
    for part, info in chain:
        if uid is not None and info.st_uid not in (uid, 0):
            return PluginError("plg.err.other_owner", path=path, entry=part, uid=info.st_uid)
        writable = info.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
        sticky = part != real and info.st_mode & stat.S_ISVTX and info.st_uid == 0
        if writable and not sticky:
            return PluginError("plg.err.writable", path=path, entry=part)
    return None


def load_plugins(
    directories: Optional[List[Path]] = None,
    include_builtin: bool = True,
) -> tuple:
    """Load every plugin found, returning ``(plugins, problems)``. Never raises: each problem
    is a :class:`PluginError`, which whoever prints it says in its reader's language."""
    search: List[Path] = []
    if directories is None:
        search = list(default_plugin_directories())
    else:
        if include_builtin:
            search.append(builtin_directory())
        search += [Path(directory) for directory in directories]

    plugins: List[Plugin] = []
    problems: List[PluginError] = []
    seen: Dict[str, str] = {}
    builtin = builtin_directory()

    for directory in search:
        if not directory.is_dir():
            continue
        external = directory.resolve() != builtin.resolve()
        if external:
            refusal = _refuse_if_writable_by_others(directory)
            if refusal is not None:
                problems.append(refusal)
                continue
        for path in sorted(directory.glob("*.py")):
            if path.name.startswith("_"):
                continue
            if external:
                refusal = _refuse_if_writable_by_others(path)
                if refusal is not None:
                    problems.append(refusal)
                    continue
            try:
                plugin = _load_one(path)
            except PluginError as exc:
                problems.append(exc)
                continue
            previous = seen.get(plugin.id)
            if previous is not None:
                problems.append(PluginError("plg.err.duplicate_id", path=path, id=plugin.id,
                                            previous=previous))
                continue
            seen[plugin.id] = str(path)
            plugins.append(plugin)
    return plugins, problems


def _load_one(path: Path) -> Plugin:
    if not path.is_file():
        # a directory called ``x.py``: importing it would fail with Python's own words
        raise PluginError("plg.err.not_a_file", path=path)
    module_name = f"_msc_plugin_{path.stem}_{abs(hash(str(path))) & 0xFFFFFF:x}"
    # A '.py' path that exists always yields a spec with a source loader, so
    # there is no None case to guard once the path is known to be a file.
    spec = importlib.util.spec_from_file_location(module_name, path)
    module = importlib.util.module_from_spec(cast(Any, spec))
    try:
        cast(Any, cast(Any, spec).loader).exec_module(module)
        return _declared(module, path)
    except PluginError:
        raise
    except (Exception, SystemExit) as exc:  # any failure is the plugin's, not ours:
        # importing it, or reading its declarations (a module __getattr__, a __str__ that
        # raises), ran its code -- a sys.exit() in it too, which used to end the run
        detail: Any = (TranslatableError("plg.exited") if isinstance(exc, SystemExit)
                       else str(exc) or type(exc).__name__)
        raise PluginError("plg.err.import", path=path, detail=detail) from exc


def texts(value: Any) -> List[str]:
    """A plugin's list of words (its references, the evidence of a finding, what it needs) as
    text, whatever it handed over: one value is a list of one, nothing is none, and each item
    is said as text -- a plugin's slip is not a traceback in a report (R20)."""
    items = (value if isinstance(value, (list, tuple, set, frozenset))
             else [] if value is None or value == "" else [value])
    # a ``None`` among them is nothing, never the word "None" in a report (R21)
    return [str(item) for item in items if item is not None]


def _declared(module: Any, path: Path) -> Plugin:
    """The plugin a loaded module declares, or the refusal that says what it lacks."""
    missing = [
        field_name
        for field_name in ("ID", "NAME", "SEVERITY", "DESCRIPTION")
        if not getattr(module, field_name, None)
    ]
    if missing:
        raise PluginError("plg.err.missing_one" if len(missing) == 1 else "plg.err.missing_many",
                          path=path, fields=", ".join(missing))

    check = getattr(module, "check", None)
    if not callable(check):
        raise PluginError("plg.err.no_check", path=path, function="check(service)")

    try:
        severity = Severity(str(module.SEVERITY).lower())
    except ValueError:
        raise PluginError("plg.err.severity", path=path, field="SEVERITY",
                          value=repr(module.SEVERITY),
                          valid=", ".join(level.value for level in Severity)) from None

    kind = str(getattr(module, "KIND", "vulnerability")).lower()
    if kind not in KINDS:
        raise PluginError("plg.err.kind", path=path, field="KIND", valid=", ".join(KINDS),
                          value=repr(kind))

    return Plugin(
        id=str(module.ID),
        name=str(module.NAME),
        severity=severity,
        description=str(module.DESCRIPTION),
        remediation=str(getattr(module, "REMEDIATION", "")),
        references=texts(getattr(module, "REFERENCES", [])),
        kind=kind,
        source=str(path),
        check=check,
    )
