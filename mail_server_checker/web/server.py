"""A small web front end over the same scan the command line runs.

An ADDITIONAL way in, not a replacement: the page collects the same options the
CLI takes, the scan is the same ``scan()`` with the same policy, and the report
is the same ``render()`` -- shown on the page and downloadable in every format
the tool defines, in either language. Zero dependencies, like everything else
here: the server is ``http.server`` from the standard library.

Run it with::

    python -m mail_server_checker.web [--host 127.0.0.1] [--port 8461]

Routes (the contract the three checkers share; ``web/README.md`` has it in full):

=====================================  ========================================
``GET|HEAD /``                         the page (``page.html``)
``GET|HEAD /healthz``                  ``ok`` -- for probes; reads no disk
``GET /api/meta?lang=``                languages, profiles, formats, options
``POST /api/scan``                     start a scan; answers ``{"id": ...}``
``GET /api/scan/<id>?lang=``           progress, and the summary once done
``GET /api/scan/<id>/view?lang=``      the HTML report, inline and sandboxed
``GET /api/scan/<id>/report?format=``  a download, in any format (``&lang=``)
=====================================  ========================================

Every refusal is ``{"error_code": ..., "message": ...}``: the code is stable,
for programs, and the message is in the language the request asked for.

Deployment-time functionality arrives the way containers expect, not through
web forms:

- **Custom policy**: mount it and set ``MAIL_SERVER_CHECKER_CONFIG`` (the same
  variable the CLI honours).
- **Detection plugins**: set ``MAIL_SERVER_CHECKER_WEB_PLUGIN_DIR``
  (colon-separated directories); loaded once at start-up, exactly as
  ``--plugin-dir`` would.
- **Trust**: ``MAIL_SERVER_CHECKER_WEB_CA_BUNDLE`` names a PEM bundle of roots
  to validate certificate chains against (the CLI's ``--ca-bundle``; the system
  store otherwise), and ``MAIL_SERVER_CHECKER_WEB_NO_TRUST=1`` switches trust
  evaluation off (``--no-trust``).
- **Active probes**: ``MAIL_SERVER_CHECKER_WEB_ALLOW_ACTIVE=1`` lets the form
  offer ``--active`` (Heartbleed, CCS, ROBOT, open relay, VRFY/EXPN...). Off by
  default: they are crafted, possibly disruptive, and a public form must not
  aim them at whoever it is told to.
- **Access token** (optional): set ``MAIL_SERVER_CHECKER_WEB_TOKEN`` and every
  ``/api/*`` request must carry it (``X-Auth-Token`` header, constant-time
  compare of the bytes). Leave it unset -- the default -- for **open access**:
  anyone who reaches the port uses it, on any interface, no accounts, no
  sign-in. That is the frictionless shape on a trusted LAN; setting the token is
  the one switch that closes it. For an internet-facing deployment pair the
  token with the private-target filter below and a TLS-terminating proxy.
- **Refuse internal targets**: set ``MAIL_SERVER_CHECKER_WEB_BLOCK_PRIVATE=1``
  and every host the scan would contact -- the targets, their MX exchangers, the
  SRV services, ``mta-sts.<domain>``, autoconfig/autodiscover, the OCSP, CRL and
  AIA URLs of a certificate -- is refused when it resolves to a private,
  loopback, link-local or reserved address, and so is a DNS server the request
  names. Defence in depth for an internet-facing deployment.

What deliberately stays CLI-only: the history and comparison files
(``--history``, ``--compare``) and ``--reanalyse``, which live on the operator's
filesystem.

Security posture (what this layer is, and is not):

- The web layer caps every dimension an anonymous caller could inflate -- body
  size, target count, concurrency, timeout, retries, DNS servers and the number
  of scans running at once -- so a request cannot exhaust the service.
  Responses carry ``nosniff``, ``X-Frame-Options``, a strict
  ``Content-Security-Policy`` and ``Referrer-Policy: no-referrer``; downloads
  are attachments, and the inline report view has a CSP of its own with
  ``sandbox``; the token compare is constant time; the report renderer escapes
  everything a scanned server controls (a hostile banner cannot inject script).
  ``tests/test_web*.py`` hold all of this.
- Two things it cannot fix in code, only at the boundary. First, scanning
  arbitrary hosts IS the tool's function, so an open deployment is an SSRF
  machine: gate it with the token, the private-target filter, and network
  placement (an egress firewall with no route to your internal ranges is the
  hard guarantee the app-level filter only approximates). Second,
  ``http.server`` is the standard library's basic server, not a hardened edge:
  for the open internet put it behind a reverse proxy that terminates TLS,
  rate-limits, and rejects malformed requests. Treat this as an internal tool
  unless you have done both.

Layout of this file. The three checkers (ssh, web, mail) carry the same web
front end, copied rather than shared -- the projects are independent. The
sections marked COMMON are the same code in all three, give or take the names
of the package; the ones marked MAIL are what this domain adds: its options, its
private-address filter, how a request becomes the arguments of ``scan()``.
"""

from __future__ import annotations

import argparse
import contextlib
import ipaddress
import json
import os
import re
import secrets
import socket
import sys
import tempfile
import threading
import time
from collections import OrderedDict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .. import PRODUCT_NAME, __version__, egress
from ..compliance import ComplianceError, Profile, load_profile_editions, load_profiles
from ..errors import TranslatableError, file_reason, load_json
from ..i18n import DEFAULT_LANGUAGE, LANGUAGES, Translator
from ..i18n import resolve_language as _resolve_language
from ..messages import MESSAGES
from ..models import (
    ComplianceStatus,
    EndpointResult,
    MailScanReport,
    MailTargetResult,
    TrustStatus,
)
from ..pki.certificates import load_trust_store
from ..plugins import load_plugins
from ..policy import Policy, PolicyError, default_policy_path
from ..reanalysis import rejudge
from ..reporting import EXTENSIONS, FORMATS, render
from ..reporting.common import (
    LIST_LIMIT,
    capped,
    named,
    priorities,
    system_error_text,
    target_error_text,
    unchecked,
)
from ..reporting.expiry import DEFAULT_EXPIRY_WINDOW
from ..starttls import DEFAULT_TIMEOUT
from ..targets import TargetError, build_targets, parse_ports

__all__ = ["create_server", "main"]

# =========================================================================== #
# MAIL -- names                                                                #
# =========================================================================== #

#: The command's name: downloads are called ``<TOOL_SLUG>-<id><extension>``.
TOOL_SLUG = "mail-server-checker"
#: Set truthy to REQUIRE a token: every /api request must then carry a matching
#: X-Auth-Token. Unset (the default) the API is OPEN -- anyone who can reach the
#: port uses it, no accounts, no sign-in. Setting a token is the one switch that
#: closes it; on a public edge pair it with BLOCK_PRIVATE_VAR and a TLS proxy.
TOKEN_VAR = "MAIL_SERVER_CHECKER_WEB_TOKEN"
#: Directories of detection plugins, colon-separated (``--plugin-dir``). Unset,
#: the CLI's own search applies (the built-in ones and
#: ``MAIL_SERVER_CHECKER_PLUGIN_DIR``).
PLUGIN_VAR = "MAIL_SERVER_CHECKER_WEB_PLUGIN_DIR"
#: When set to a truthy value, every host the scan would contact that resolves to
#: a private, loopback, link-local or otherwise-reserved address is refused --
#: not only the targets typed in the form: an MX record, an SRV record or a
#: certificate's OCSP URL can point anywhere. Defence in depth for an
#: internet-facing deployment; the hard guarantee is network egress control.
BLOCK_PRIVATE_VAR = "MAIL_SERVER_CHECKER_WEB_BLOCK_PRIVATE"
#: A PEM bundle of roots to validate certificate chains against (``--ca-bundle``).
CA_BUNDLE_VAR = "MAIL_SERVER_CHECKER_WEB_CA_BUNDLE"
#: Truthy: do not evaluate certificate trust at all (``--no-trust``).
NO_TRUST_VAR = "MAIL_SERVER_CHECKER_WEB_NO_TRUST"
#: Truthy: the form may ask for the active probes (``--active``). OFF by default.
ALLOW_ACTIVE_VAR = "MAIL_SERVER_CHECKER_WEB_ALLOW_ACTIVE"
DEFAULT_WEB_PORT = 8461

# =========================================================================== #
# COMMON -- ceilings                                                           #
# =========================================================================== #

#: Finished jobs kept for download. Oldest evicted beyond this; a container
#: serving one team does not need more, and unbounded memory is a bug.
MAX_JOBS = 64

# --- Resource ceilings. Every dimension an anonymous caller could inflate has
# a cap, because "publish it on the internet" means someone will try. Generous
# for real use, finite against abuse. --------------------------------------- #
#: Largest request body accepted, before it is read (a huge Content-Length must
#: not turn into a huge allocation). Covers targets + a pasted inventory.
MAX_BODY_BYTES = 2 * 1024 * 1024
#: Most targets one request may ask for. Beyond this it is a scan of somebody
#: else's estate, or an attempt to tie up the service.
MAX_TARGETS = 2048
#: Most DNS servers one request may name.
MAX_DNS_SERVERS = 8
#: Scans allowed to run at once across all callers. Past this the answer is
#: 503, not an unbounded pile of threads and sockets.
MAX_RUNNING_JOBS = 8
#: Handler threads (TCP connections) allowed at once. Bounds the one dimension
#: the token cannot -- a connection is accepted, and its thread spawned, before
#: auth runs -- so a flood cannot exhaust threads/FDs anonymously. The reverse
#: proxy is still the real edge; this is the in-process floor.
MAX_CONNECTIONS = 64
#: Most ports one request may name, and most services (targets x ports) one job may ask for:
#: past these a request is a port scan, not an audit (each service is hundreds of connections).
MAX_PORTS = 16
MAX_SERVICES = 2048
#: How long one job may run in all. A hostile server is bounded per connection and per service
#: (see the scanner's budget), but a long list of them is not; past this the job is cancelled,
#: keeps what it measured and is marked ``timeout``, and its slot is free again.
MAX_JOB_SECONDS = 1800.0
#: How long a client has to send a whole request (line, headers, body) once it connects, or
#: between two requests on a kept-alive connection: a slow-loris client that trickles a header
#: under the per-read timeout no longer holds a connection for ever.
REQUEST_SECONDS = 15.0
#: Most connections that may be waiting for their request at once. Past it the one that has
#: waited longest is dropped: idle or trickling connections can never take every slot, so a
#: real request -- the health probe of the orchestrator above all -- always gets one.
MAX_WAITING_CONNECTIONS = 32
#: How many finished targets the progress payload lists (the newest). The page
#: polls it every second; a fleet of two thousand must not make that heavy.
MAX_RECENT = 20

# =========================================================================== #
# MAIL -- ceilings and defaults of this domain's options                      #
# =========================================================================== #

#: Upper bounds on the numeric knobs, so none can be set to "occupy a worker
#: forever". Lower than the CLI's, on purpose: a shared public form is not an
#: operator tuning their own machine. ``retries`` is the CLI's: the number of
#: ATTEMPTS an unreachable service gets, so 1 means no second try.
LIMITS = {
    "timeout": (0.1, 120.0),
    "concurrency": (1, 32),
    "retries": (1, 5),
    "expiry_window": (0, 3650),
}
#: The value each numeric option takes when the request leaves it out -- the
#: CLI's defaults. Served by /api/meta so the form starts from the same place.
DEFAULTS: Dict[str, float] = {
    "timeout": DEFAULT_TIMEOUT,
    "concurrency": 1,
    "retries": 1,
    "expiry_window": DEFAULT_EXPIRY_WINDOW,
}
#: The boolean options the form offers, by their request names (``active`` only
#: where the deployment allows it: see ``_meta_options``).
FLAGS = ("summary_only", "notes", "no_config_suggestions")
#: The ports the form suggests: the inbound MX, submission, and the mailbox
#: services with STARTTLS and over implicit TLS.
SUGGESTED_PORTS = (25, 465, 587, 143, 993, 110, 995)
#: An SNI is a host name: what a TLS client may put in server_name (RFC 6066 3).
_SNI = re.compile(r"[A-Za-z0-9_](?:[A-Za-z0-9_.-]{0,251}[A-Za-z0-9_.])?")

# =========================================================================== #
# COMMON -- content types and headers                                          #
# =========================================================================== #

_PAGE = Path(__file__).with_name("page.html")

_CONTENT_TYPES = {
    "console": "text/plain; charset=utf-8",
    "text": "text/plain; charset=utf-8",
    "html": "text/html; charset=utf-8",
    "json": "application/json; charset=utf-8",
    "sarif": "application/json; charset=utf-8",
    "csv": "text/csv; charset=utf-8",
    "inventory": "text/markdown; charset=utf-8",
    "openmetrics": "application/openmetrics-text; version=1.0.0; charset=utf-8",
}

#: Locks in the browser: no framing, no sniffing, and a policy that forbids
#: loading anything off-origin. The page is entirely self-contained, so the
#: strictest CSP that still lets its own inline script run is the right one.
#: ``frame-src blob:`` is the one opening: the report is shown in an iframe
#: built from a blob the page fetched (so the token travels in a header, never
#: in a URL), and a blob document inherits this policy.
_SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
        "img-src data:; connect-src 'self'; frame-src blob:; base-uri 'none'; "
        "form-action 'none'; frame-ancestors 'none'"
    ),
}

#: The inline report view: the report's own style and script, nothing else,
#: sandboxed (an opaque origin with no access to the page or its token) and
#: frameable only by this origin. Opened directly in a tab it is just as shut.
_VIEW_HEADERS = {
    "X-Frame-Options": "SAMEORIGIN",
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
        "img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'self'; "
        "sandbox allow-scripts allow-popups allow-popups-to-escape-sandbox"
    ),
}

#: Appended to the inline view: the report tells the page how tall it is, so
#: the iframe grows with it instead of nesting a second scroll bar (it cannot
#: be measured from outside: the sandbox makes it another origin). It posts a
#: number and nothing else, again whenever the body changes size (a narrower
#: iframe wraps more, a section opens), and the page checks it came from its
#: own iframe.
_VIEW_HEIGHT_SCRIPT = (
    "<script>(function(){var last=0;function s(){"
    "var h=Math.ceil(document.body.getBoundingClientRect().height);"
    "if(h!==last){last=h;parent.postMessage({reportHeight:h},'*')}}"
    "addEventListener('load',s);addEventListener('resize',s);"
    "document.addEventListener('toggle',s,true);"
    "document.addEventListener('click',function(){setTimeout(s,60)});"
    "if(window.ResizeObserver){new ResizeObserver(s).observe(document.body)}})();</script>"
)

# =========================================================================== #
# COMMON -- refusals, in the caller's language                                 #
# =========================================================================== #




class WebError(TranslatableError, ValueError):
    """A request the API refuses, with the HTTP status it is refused with.

    Its key is its identity (``web.err.<code>``): the JSON answer carries the
    code for programs and the sentence in the caller's language for people.
    ``str()`` is the English sentence, as for every :class:`TranslatableError`.
    """

    http_status = 400

    @property
    def code(self) -> str:
        return self.key.rsplit(".", 1)[-1]


class TooBusyError(WebError):
    """Raised when the concurrent-scan ceiling is reached; becomes a 503."""

    http_status = 503


def _translator(language: str) -> Translator:
    return Translator(language, MESSAGES)


def _error_payload(error: TranslatableError, language: str) -> Dict[str, str]:
    code = error.code if isinstance(error, WebError) else error.key
    return {"error_code": code, "message": error.localised(_translator(language))}


def _pick_language(*candidates: Any) -> str:
    """The first language a caller named, else English -- never the server's locale.

    ``es``, ``es_ES`` and ``es-ES`` are all Spanish (the CLI's leniency). A web
    server's own locale says nothing about the person at the browser, so unlike
    the command line it is not a fallback here.
    """
    for candidate in candidates:
        if isinstance(candidate, str) and candidate.strip():
            return _resolve_language(candidate.strip())
    return DEFAULT_LANGUAGE


def _accept_language(header: Optional[str]) -> str:
    """The first tag of an ``Accept-Language`` header, or ``""``."""
    return (header or "").split(",", 1)[0].split(";", 1)[0].strip()


def _body_length(header_value: Optional[str]) -> int:
    """The validated request-body length, or raise WebError.

    A pure helper so the malformed cases are testable without a socket (and so
    a handler thread's coverage never hides them).
    """
    try:
        length = int(header_value or 0)
    except ValueError:
        raise WebError("web.err.bad_length") from None
    if length < 0:
        raise WebError("web.err.bad_length")
    return length


def _token_matches(supplied: str, expected: str) -> bool:
    """Constant-time comparison of the BYTES of two tokens.

    ``http.server`` decodes headers as Latin-1, so a header is turned back into
    the bytes that came over the wire and compared with the UTF-8 bytes of the
    configured token. ``compare_digest`` on two ``str`` raises TypeError as
    soon as either holds a non-ASCII character -- which turned a wrong token
    into a crashed handler instead of a 401.
    """
    return secrets.compare_digest(supplied.encode("latin-1"), expected.encode("utf-8"))


def _is_private_address(address: str) -> bool:
    """Whether ``address`` is anything but a public unicast address -- the BLOCK_PRIVATE rule.

    ``not is_global`` rather than a list of private ranges: the shared address space of
    RFC 6598 (100.64.0.0/10: carrier-grade NAT, Tailscale, some CNIs) and the site-local
    fec0::/10 are neither "private" nor public, and passed. An IPv6 address that carries an
    IPv4 one (mapped, 6to4, NAT64) is judged by the IPv4 address too. A scope id (``%eth0``)
    is dropped first; anything that is not an address is refused."""
    try:
        ip = ipaddress.ip_address(address.split("%", 1)[0])
    except ValueError:
        return True
    candidates = [ip]
    if isinstance(ip, ipaddress.IPv6Address):
        embedded = [ip.ipv4_mapped, ip.sixtofour]
        if ip in _NAT64:
            embedded.append(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
        candidates += [inner for inner in embedded if inner is not None]
        if ip.is_site_local:  # fec0::/10: deprecated, but Python still calls it global
            return True
    return any(not candidate.is_global or candidate.is_multicast for candidate in candidates)


#: The well-known NAT64 prefix (RFC 6052): its last 32 bits are an IPv4 address.
_NAT64 = ipaddress.ip_network("64:ff9b::/96")


# =========================================================================== #
# MAIL -- what the common summary counts: services, and a target's line        #
# =========================================================================== #


def _services(report: MailScanReport) -> List[EndpointResult]:
    """Every mail service the scan probed: the unit the cards count, because a
    domain is reachable or not service by service (its MX on 25, its IMAP...)."""
    return [endpoint for result in report.results for endpoint in result.endpoints]


def _where(endpoint: EndpointResult) -> str:
    return f"{endpoint.host}:{endpoint.port}"


def _progress_entry(result: MailTargetResult, ladder: Sequence[str]) -> Dict[str, Any]:
    """One finished target, as the progress panel lists it: reachable when any of
    its services answered (or it has none to answer, a null MX), with the worst
    grade and the lowest score among them."""
    reachable = [endpoint for endpoint in result.endpoints if endpoint.reachable]
    grades = [endpoint.grade for endpoint in reachable if endpoint.grade]
    scores = [endpoint.score.final_score for endpoint in reachable
              if endpoint.score is not None]
    return {
        "target": result.target.raw,
        "ok": bool(reachable) or (not result.endpoints and result.error is None),
        "grade": _worst(grades, ladder),
        "score": min(scores) if scores else None,
    }


def _worst(grades: Sequence[str], ladder: Sequence[str]) -> Optional[str]:
    if not grades:
        return None
    return max(grades, key=lambda grade: ladder.index(grade) if grade in ladder else len(ladder))


def _outcomes(report: MailScanReport) -> List[Any]:
    """Every conformance outcome: the domain-level ones and each service's."""
    outcomes: List[Any] = []
    for result in report.results:
        outcomes.extend(result.compliance)
        for endpoint in result.endpoints:
            outcomes.extend(endpoint.compliance)
    return outcomes


# =========================================================================== #
# COMMON -- jobs and their summary                                             #
# =========================================================================== #


def _listed(key: str, items: Sequence[Any], t: Translator) -> Dict[str, Any]:
    """``key``: the first of ``items`` the reports would name (:func:`common.capped`), and
    ``key_more``: their "and N more", in the page's language -- empty when none is left out."""
    shown, remaining = capped(items)
    return {key: shown, f"{key}_more": t("rep.val.and_more", n=remaining) if remaining else ""}


def _summary(report: MailScanReport, policy: Policy, required: Sequence[str],
             required_ids: Sequence[str] = (),
             language: str = DEFAULT_LANGUAGE) -> Dict[str, Any]:
    """The common summary: what the page's cards and «Fix first» show.

    The same keys in the three checkers, so the page that reads them is the
    same page. ``required_failed`` are the required standards that at least one
    target fails ('all' required means every one evaluated); ``required_unassessed``,
    the ones no target fails but some could not be assessed on -- a service that could
    not be scanned, a target the standard could not be judged on --, never presented as
    met nor as failed; ``unassessed_targets`` names those places. In this checker the
    counted unit is the mail service. (The command line's --require-profile counts both
    as not satisfied.) Every text in it is in ``language``, the reasons unreachable
    services give too.
    """
    t = _translator(language)
    services = _services(report)
    reachable = [endpoint for endpoint in services if endpoint.reachable]
    grades: Dict[str, int] = {}
    ceilings: Dict[str, int] = {}
    for endpoint in reachable:
        if endpoint.grade:
            # A partial scan's grade is a ceiling (the report prints it as "≤A+"): counted
            # apart, never as a measured grade (R3-06).
            counted = ceilings if endpoint.incomplete else grades
            counted[endpoint.grade] = counted.get(endpoint.grade, 0) + 1
    ladder = policy.grade_ladder
    worst = _worst(list(grades) + list(ceilings), ladder)
    # With a partial service the worst grade is only an upper bound: that service may be
    # anything below its ceiling -- unless the worst is already the bottom of the ladder.
    bound = any(endpoint.incomplete for endpoint in reachable) and worst != ladder[-1]
    profiles: Dict[str, Dict[str, int]] = {}
    failing = set()
    for outcome in _outcomes(report):
        counts = profiles.setdefault(
            outcome.profile_id, {"pass": 0, "fail": 0, "not_assessed": 0})
        key = {ComplianceStatus.PASS: "pass", ComplianceStatus.FAIL: "fail"}.get(
            outcome.status, "not_assessed")
        counts[key] += 1
        if outcome.status is ComplianceStatus.FAIL:
            failing.add(outcome.profile_id)
    # «All» required is every standard the run asked for -- also one no target could be
    # judged on, which is then not assessed, never met (rule 32).
    asked = (sorted(set(profiles) | set(report.profiles_evaluated)) if "all" in required
             else list(required_ids))
    required_failed = [profile_id for profile_id in asked if profile_id in failing]
    # Where a required standard could not be assessed: a service that could not be scanned
    # (judged against no standard), an outcome not assessed, a target it is missing on.
    unassessed: Dict[str, set] = {}
    for result in report.results:
        here = {o.profile_id: o for o in result.compliance}
        unassessed.update({result.target.raw: set(asked) - set(here) - {
            o.profile_id for e in result.endpoints for o in e.compliance}})
        for place, outcomes in [(result.target.raw, list(here.values()))] + [
                (_where(e), e.compliance) for e in result.endpoints]:
            unassessed.setdefault(place, set()).update(
                o.profile_id for o in outcomes
                if o.status is ComplianceStatus.NOT_ASSESSED and o.profile_id in asked)
        unassessed.update({_where(e): set(asked) for e in result.endpoints if not e.reachable})
    required_unassessed = [profile_id for profile_id in asked if profile_id not in failing
                           and any(profile_id in ids for ids in unassessed.values())]
    unassessed_targets = [place for place, ids in unassessed.items()
                          if ids & set(required_unassessed)]
    required_met = [profile_id for profile_id in asked
                    if profile_id not in failing and profile_id not in required_unassessed]
    average = report.summary.average_score
    return {
        "total": len(services),
        "reachable": len(reachable),
        "unreachable": len(services) - len(reachable),
        # Every list of services or targets is capped as the reports cap it, with the same
        # "and N more" (reporting.common.capped, R17-01): the counts above stay whole.
        **_listed("unreachable_targets", [
            {"target": _where(endpoint), "error": _unreachable_reason(endpoint.error or "", t)}
            for endpoint in services if not endpoint.reachable], t),
        "average_score": None if average is None else round(average, 1),
        "worst_grade": worst,
        "worst_grade_bound": bound,
        "grades": {grade: grades[grade] for grade in ladder if grade in grades},
        "grades_incomplete": {grade: ceilings[grade] for grade in ladder if grade in ceilings},
        # «Fix first» and the required standards not met, capped the same way, each with
        # its "and N more" (R18-01).
        **_listed("fix_first", [
            {"target": entry.target, "severity": entry.severity.value, "title": entry.title}
            for entry in priorities(report)], t),
        "profiles": profiles,
        "required": list(required),
        **_listed("required_met", required_met, t),
        **_listed("required_failed", required_failed, t),
        **_listed("required_unassessed", required_unassessed, t),
        **_listed("unassessed_targets", unassessed_targets, t),
        # MAIL: the domains and hosts asked for, beside the services they came to.
        "targets": len(report.results),
        # MAIL: whether the active probes ran, so the page says what they left unassessed.
        "active_probes": report.active_probes,
        # What was NOT measured, so the page says it as the reports do: services scanned only
        # in part (a server limiting connections, a time limit), targets that could not be
        # scanned whole (their MX lookup, an MX or SRV name, the domain checks), and services
        # whose certificate chain was not judged (no trust store, or --no-trust).
        "incomplete": len([endpoint for endpoint in services if endpoint.incomplete]),
        **_listed("incomplete_targets", [
            {"target": _where(endpoint), "unmeasured": list(endpoint.unmeasured)}
            for endpoint in services if endpoint.incomplete], t),
        **_listed("target_errors", [
            # Its error in the page's language, the words of the reports (rule 40).
            {"target": result.target.raw,
             "error": target_error_text(result.error, t)}
            for result in report.results if result.error], t),
        "trust_unchecked": len([
            endpoint for endpoint in reachable
            if endpoint.certificate is not None
            and endpoint.certificate.trust is TrustStatus.NOT_CHECKED]),
        # Everything else the reports say was not checked, from the same source they read
        # (reporting.common.unchecked): DNSSEC that could not be validated, SASL mechanisms
        # inside TLS that could not be read. The page shows these sentences as they are.
        # Each notice's places, capped like every other list, with its "and N more".
        "not_checked": [
            {"kind": notice.kind, **_listed("where", list(notice.where), t), "text": notice.text}
            for notice in unchecked(report, t, web=True)
            # the page has its own blocks for these (``target_errors`` for a target's error)
            if notice.kind not in ("active-probes", "incomplete", "trust", "target-error",
                                   "target-not-scanned")
        ],
    }


class Job:
    """One scan: its progress while running, its report when done."""

    def __init__(self, language: str, policy: Policy, total: int,
                 presentation: Dict[str, Any], required: List[str],
                 profiles: Sequence[Profile] = (), required_ids: Sequence[str] = ()):
        self.id = secrets.token_urlsafe(8)
        self.language = language
        self.policy = policy
        self.total = total
        self.presentation = presentation
        self.required = required
        self.required_ids = list(required_ids)
        #: What the scan evaluated: judging the same observations in the other
        #: language needs exactly the same profiles.
        self.profiles = tuple(profiles)
        self.started_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        self.done = 0
        self.recent: List[Dict[str, Any]] = []
        self.status = "running"
        self.error = ""
        self.report: Optional[MailScanReport] = None
        #: Set when the job reaches MAX_JOB_SECONDS: the scan stops what it is doing.
        self.cancel = threading.Event()
        #: Rendered output, cached per format and language: a report is
        #: re-requested (each download, the view, a language switch) and
        #: rendering is O(targets), so the same bytes are produced once.
        self.rendered: Dict[str, bytes] = {}
        #: The report judged in another language, cached the same way.
        self._translated: Dict[str, Tuple[MailScanReport, Policy]] = {}
        self._lock = threading.Lock()

    def tick(self, result: Optional[MailTargetResult] = None) -> None:
        """One target finished. Called from several scanner threads at once, so
        the update is locked -- an unlocked += drops updates."""
        with self._lock:
            self.done += 1
            if result is not None:
                self.recent.append(_progress_entry(result, self.policy.grade_ladder))
                del self.recent[:-MAX_RECENT]

    def report_in(self, language: str) -> Tuple[MailScanReport, Policy]:
        """The finished report and its policy, judged in ``language``.

        The scan's own language is the report as it came; the other is the
        same observations judged again under that language's policy (nothing
        is contacted), once, then kept.
        """
        assert self.report is not None  # guarded by the callers
        if language == self.language:
            return self.report, self.policy
        with self._lock:
            cached = self._translated.get(language)
            if cached is None:
                policy = Policy.load(path=self.policy.source, language=language)
                cached = (
                    rejudge(self.report, policy, self.profiles, _translator(language)),
                    policy,
                )
                self._translated[language] = cached
        return cached

    def as_status(self, language: Optional[str] = None) -> Dict[str, Any]:
        language = language or self.language
        with self._lock:
            payload: Dict[str, Any] = {
                "id": self.id, "status": self.status,
                "done": self.done, "total": self.total,
                "started_at": self.started_at, "lang": self.language,
                "recent": list(self.recent),
            }
        payload["timed_out"] = self.status == "timeout"
        if self.status == "error":
            error = WebError("web.err.scan_failed", detail=self.error)
            payload.update(_error_payload(error, language))
        if self.report is not None:
            report, policy = self.report_in(language)
            payload["summary"] = _summary(
                report, policy, self.required, self.required_ids, language
            )
        return payload


class _State:
    """What the handler needs beyond the request: jobs and configuration."""

    def __init__(self, token: str, plugins: Tuple[Any, ...], block_private: bool,
                 ca_bundle: Optional[str] = None, no_trust: bool = False,
                 allow_active: bool = False):
        self.token = token
        self.plugins = plugins
        self.block_private = block_private
        self.ca_bundle = ca_bundle
        self.no_trust = no_trust
        self.allow_active = allow_active
        #: How many roots the trust store holds, counted on first use.
        self.trust_roots: Optional[int] = None
        self.jobs: OrderedDict[str, Job] = OrderedDict()
        self.running = 0
        self.lock = threading.Lock()

    def reserve(self) -> None:
        """Claim one of the concurrent-scan slots, or refuse."""
        with self.lock:
            if self.running >= MAX_RUNNING_JOBS:
                raise TooBusyError("web.err.busy", n=MAX_RUNNING_JOBS)
            self.running += 1

    def release(self) -> None:
        with self.lock:
            self.running = max(0, self.running - 1)

    def add(self, job: Job) -> None:
        """Keep ``job``; past :data:`MAX_JOBS`, forget the oldest FINISHED ones -- never one
        still running, whose page would lose it mid-scan (at most MAX_RUNNING_JOBS run)."""
        with self.lock:
            self.jobs[job.id] = job
            finished = [key for key, kept in self.jobs.items() if kept.status != "running"]
            while len(self.jobs) > MAX_JOBS and finished:
                del self.jobs[finished.pop(0)]

    def get(self, job_id: str) -> Optional[Job]:
        with self.lock:
            return self.jobs.get(job_id)

    def remove(self, job_id: str) -> None:
        with self.lock:
            self.jobs.pop(job_id, None)


def _render_job(job: Job, output_format: str, language: Optional[str] = None) -> bytes:
    """The finished report in one format and language, rendered once and kept."""
    if output_format not in FORMATS:
        raise WebError(
            "web.err.unknown_format", name=output_format, valid=", ".join(sorted(FORMATS))
        )
    language = language or job.language
    cache_key = f"{output_format}:{language}"
    cached = job.rendered.get(cache_key)
    if cached is not None:
        return cached
    report, _policy = job.report_in(language)
    body = render(
        report, output_format, _translator(language),
        summary_only=job.presentation.get("summary_only", False),
        notes=job.presentation.get("notes", False),
        include_config_snippet=not job.presentation.get("no_config_suggestions", False),
        expiry_window=job.presentation.get("expiry_window", DEFAULT_EXPIRY_WINDOW),
        surface="web",
    ).encode("utf-8")
    job.rendered[cache_key] = body
    return body


def _render_view(job: Job, language: Optional[str] = None) -> bytes:
    """The HTML report for the inline view: the download plus its height reporter."""
    document = _render_job(job, "html", language)
    return document.replace(b"</body>", _VIEW_HEIGHT_SCRIPT.encode("utf-8") + b"</body>", 1)


# =========================================================================== #
# MAIL -- reading a request                                                    #
# =========================================================================== #


def _parse_request(body: Any) -> Dict[str, Any]:
    """Validate the scan request into plain values, or raise WebError.

    The names mirror the CLI options on purpose: the page is a form over the
    same vocabulary, not a second vocabulary.
    """
    if not isinstance(body, dict):
        raise WebError("web.err.body_not_object")

    def _list_of_str(name: str, cap: int) -> List[str]:
        value = body.get(name, [])
        if not isinstance(value, list) or any(not isinstance(x, str) for x in value):
            raise WebError("web.err.not_a_list", name=name)
        cleaned = [x.strip() for x in value if x.strip()]
        if len(cleaned) > cap:
            raise WebError("web.err.list_too_long", name=name, n=len(cleaned), cap=cap)
        return cleaned

    targets = _list_of_str("targets", MAX_TARGETS)
    inventory = body.get("inventory", "")
    if not isinstance(inventory, str):
        raise WebError("web.err.inventory_not_text")
    if inventory.count("\n") + 1 > MAX_TARGETS:
        raise WebError("web.err.inventory_lines", cap=MAX_TARGETS)
    if not targets and not inventory.strip():
        raise WebError("web.err.nothing_to_scan")

    def _number(name: str) -> float:
        low, high = LIMITS[name]
        value = body.get(name, DEFAULTS[name])
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise WebError("web.err.not_a_number", name=name)
        if not (low <= value <= high):
            raise WebError("web.err.out_of_range", name=name, low=low, high=high)
        return float(value)

    def _whole(name: str) -> int:
        value = body.get(name, int(DEFAULTS[name]))
        if isinstance(value, bool) or not isinstance(value, int):
            raise WebError("web.err.not_whole", name=name)
        low, high = LIMITS[name]
        if not (low <= value <= high):
            raise WebError("web.err.out_of_range", name=name, low=low, high=high)
        return value

    def _flag(name: str) -> bool:
        return bool(body.get(name, False))

    sni = body.get("sni", "")
    if not isinstance(sni, str):
        raise WebError("web.err.not_text", name="sni")
    sni = sni.strip()
    if sni and not _SNI.fullmatch(sni):
        raise WebError("web.err.bad_sni")

    dns_servers = _list_of_str("dns_servers", MAX_DNS_SERVERS)
    for server in dns_servers:
        try:
            ipaddress.IPv4Address(server)
        except ValueError:
            raise WebError("web.err.bad_dns_server", value=server) from None

    ports = _ports(body)
    if len(ports) > MAX_PORTS:
        raise WebError("web.err.list_too_long", name="port", n=len(ports), cap=MAX_PORTS)
    lines = len(targets) + len([line for line in inventory.splitlines() if line.strip()])
    if lines * max(len(ports), 1) > MAX_SERVICES:
        raise WebError("web.err.too_many_services", n=lines * max(len(ports), 1),
                       cap=MAX_SERVICES)
    return {
        "targets": targets,
        "inventory": inventory,
        "ports": ports,
        "timeout": _number("timeout"),
        "concurrency": _whole("concurrency"),
        "retries": _whole("retries"),
        "sni": sni,
        "dns_servers": dns_servers,
        "active": _flag("active"),
        "profiles": _list_of_str("profiles", 128),
        "require": _list_of_str("require", 128),
        "lang": _pick_language(body.get("lang")),
        "summary_only": _flag("summary_only"),
        "notes": _flag("notes"),
        "no_config_suggestions": _flag("no_config_suggestions"),
        "expiry_window": _whole("expiry_window"),
    }


def _ports(body: Dict[str, Any]) -> List[int]:
    """The ports for hosts that name none (the CLI's ``-p``), or empty for its default."""
    value = body.get("port")
    if value is None or value == "":
        return []
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        raise WebError("web.err.bad_ports", detail=repr(value))
    try:
        return parse_ports(str(value))
    except TargetError as exc:
        raise WebError("web.err.bad_ports", detail=exc) from exc


def _resolve_profiles(
    wanted: List[str], require: List[str]
) -> Tuple[List[Profile], List[str]]:
    """The CLI's rules, held here too: ids must exist, require ⊆ evaluate.

    Returns the profiles to evaluate and the ids of the required ones. Nothing
    picked evaluates nothing, exactly as the command line does without
    --profile, and the report carries the notice saying so. The synthetic id
    'all' stands for every profile the tool ships (each in its edition in
    force); ``id@edition`` picks another edition.
    """
    available, editions = _load_profiles()

    def resolve(selectors: List[str]) -> List[Profile]:
        resolved: List[Profile] = []
        for selector in selectors:
            if selector == "all":
                chosen = [available[profile_id] for profile_id in sorted(available)]
            else:
                profile = available.get(selector) or editions.get(selector)
                if profile is None:
                    raise WebError("web.err.unknown_profile", id=selector)
                chosen = [profile]
            resolved += [profile for profile in chosen if profile not in resolved]
        return resolved

    evaluated = resolve(wanted)
    required = resolve(require)
    # Requiring implies evaluating, as on the command line: a gate on a
    # profile nobody measured would never fire.
    evaluated += [profile for profile in required if profile not in evaluated]
    return evaluated, [profile.id for profile in required]


def _load_profiles() -> Tuple[Dict[str, Profile], Dict[str, Profile]]:
    """The shipped profiles and their editions, or a refusal saying they cannot be read
    (a damaged installation): a 500 with the reason, never a crashed handler."""
    try:
        return load_profiles(), load_profile_editions()
    except ComplianceError as exc:
        error = WebError("web.err.profiles", detail=str(exc))
        error.http_status = 500
        raise error from exc


def _refuse_private_targets(targets: Any) -> None:
    """Refuse up front a target that IS an internal address.

    The polite half of the filter, on by ``BLOCK_PRIVATE_VAR``: the caller is told at once
    which target was turned away. Only an address typed in is judged here, because judging
    a name means resolving it, and a resolution has no time limit this thread could hold to:
    a DNS server that never answers held the request -- and, with enough of them, every
    connection the server admits, ``/healthz`` included. A name is judged where its scan runs:
    the network layer (:mod:`..budget`) resolves it within the job's own limits and
    cancellation, refuses it when ANY of its addresses is internal (the target's error, like a
    refused connection), and holds every other connection of the scan to the same rule.
    """
    for target in targets:
        if _is_ip_literal(target.host) and _is_private_address(target.host):
            raise WebError("web.err.private_target", host=target.host)


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _refuse_private_dns(dns_servers: List[str]) -> None:
    """A DNS server the request names is another host this service reaches out
    to (over UDP, which the connection guard does not see), so the
    private-address filter has to cover it too."""
    for server in dns_servers:
        if _is_private_address(server):
            raise WebError("web.err.private_dns", host=server)


# =========================================================================== #
# MAIL -- from a request to a running scan                                     #
# =========================================================================== #


def _start_scan(state: _State, request: Dict[str, Any]) -> Job:
    """Build everything the scan needs and launch it on its own thread."""
    from ..scanner import scan

    try:
        policy = Policy.load(language=request["lang"])
    except PolicyError as exc:
        raise WebError("web.err.policy", detail=exc.localised(_translator(request["lang"]))
                       ) from exc
    # The list it returns is the one to scan with, not just a validation:
    # a required profile joins the evaluated ones.
    evaluated, required_ids = _resolve_profiles(request["profiles"], request["require"])
    if request["active"] and not state.allow_active:
        raise WebError("web.err.active_not_allowed")

    files: List[Path] = []
    inventory_path = ""
    if request["inventory"].strip():
        try:
            with tempfile.NamedTemporaryFile(
                "w", suffix=".txt", prefix="msc-web-", delete=False, encoding="utf-8"
            ) as holder:
                inventory_path = holder.name
                holder.write(request["inventory"])
        except OSError:
            if inventory_path:
                os.unlink(inventory_path)
            raise WebError("web.err.inventory_stage") from None
        files = [Path(inventory_path)]
    try:
        targets, errors = build_targets(request["targets"], files, request["ports"])
    finally:
        if inventory_path:
            os.unlink(inventory_path)
    if errors:
        # The parser labels inventory errors with the temp path; the caller has
        # no business seeing it (it names the tempdir and the naming scheme).
        # Rendered in the caller's language first, then the path is replaced --
        # only when there IS a temp path: replacing "" would corrupt every one.
        t = _translator(request["lang"])
        rendered = [error.localised(t) for error in errors]
        if inventory_path:
            rendered = [line.replace(inventory_path, "inventory") for line in rendered]
        # Named with the common cap and its "and N more" (R18-01): two thousand bad lines
        # must not come back as one two-thousand-item message.
        raise WebError("web.err.bad_targets", detail=named(rendered, t, "; "))
    if not targets:
        raise WebError("web.err.no_valid_target")
    # The two target sources are capped apart; their sum must not exceed the cap.
    if len(targets) > MAX_TARGETS:
        raise WebError("web.err.too_many_targets", cap=MAX_TARGETS)
    if state.block_private:
        _refuse_private_targets(targets)
        _refuse_private_dns(request["dns_servers"])

    job = Job(
        language=request["lang"],
        policy=policy,
        total=len(targets),
        presentation={
            "summary_only": request["summary_only"],
            "notes": request["notes"],
            "no_config_suggestions": request["no_config_suggestions"],
            "expiry_window": request["expiry_window"],
        },
        required=request["require"],
        profiles=evaluated,
        required_ids=required_ids,
    )
    # Claim a concurrency slot last, once the request is known good, so a
    # rejected request never consumes one. TooBusyError propagates to a 503.
    state.reserve()
    state.add(job)

    command_line = _equivalent_command(request, state, policy)

    def work() -> Optional[MailScanReport]:
        started = time.monotonic()
        # The job's own time limit: once it passes, every probe still running or to come stops
        # (scan() hands the event to its pool), the report keeps what was measured and says
        # what was not, and the job ends as ``timeout`` -- its slot is never held for ever.
        timer = threading.Timer(MAX_JOB_SECONDS, job.cancel.set)
        timer.daemon = True
        timer.start()
        # The filter is this thread's (and, through scan(), its pool's): every host the
        # scan contacts -- MX, SRV, mta-sts, OCSP/CRL/AIA URLs -- not the rest of the
        # process, whose own connections (this server, a client in the same process)
        # are none of its business.
        egress.set_filter(_is_private_address if state.block_private else None)
        report = scan(
            targets, timeout=request["timeout"], language=request["lang"],
            plugins=state.plugins, active=request["active"], config=policy.source,
            concurrency=request["concurrency"], sni=request["sni"] or None,
            ca_bundle=state.ca_bundle, no_trust=state.no_trust, profiles=evaluated,
            retries=request["retries"], dns_servers=request["dns_servers"] or None,
            progress=job.tick, cancel=job.cancel,
        )
        timer.cancel()
        if report is not None:  # a test's stand-in scan may return nothing
            report.command_line = command_line
            report.duration_ms = int((time.monotonic() - started) * 1000)
        return report

    _launch(state, job, work)
    return job


def _equivalent_command(request: Dict[str, Any], state: _State, policy: Policy) -> str:
    """The command line that runs the same scan, for the report's «command» field.

    A reader of a report the web produced can repeat it, or fold it into a
    script, without guessing which boxes were ticked. Defaults are left out, as
    a person would; a pasted inventory becomes ``-f INVENTORY``, and the
    deployment's own files (a policy, a CA bundle) are named by the option and
    a placeholder, because they live in no file the reader has.
    """
    import shlex

    def num(value: float) -> str:
        return str(int(value)) if float(value).is_integer() else str(value)

    parts = [TOOL_SLUG, *request["targets"]]
    if request["inventory"].strip():
        parts += ["-f", "INVENTORY"]
    if request["ports"]:
        parts += ["-p", ",".join(str(port) for port in request["ports"])]
    numbers = (
        ("timeout", "--timeout"), ("concurrency", "--concurrency"),
        ("retries", "--retries"), ("expiry_window", "--expiry-window"),
    )
    for name, flag in numbers:
        if request[name] != DEFAULTS[name]:
            parts += [flag, num(request[name])]
    if request["sni"]:
        parts += ["--sni", request["sni"]]
    switches = (
        ("active", "--active"), ("summary_only", "--summary-only"), ("notes", "--notes"),
        ("no_config_suggestions", "--no-config-suggestions"),
    )
    parts += [flag for name, flag in switches if request[name]]
    for server in request["dns_servers"]:
        parts += ["--dns-server", server]
    if state.no_trust:
        parts.append("--no-trust")
    elif state.ca_bundle:
        parts += ["--ca-bundle", "CA_BUNDLE"]
    if Path(policy.source).resolve() != default_policy_path():
        parts += ["--config", "POLICY"]
    if request["profiles"]:
        parts += ["--profile", ",".join(request["profiles"])]
    if request["require"]:
        parts += ["--require-profile", ",".join(request["require"])]
    parts += ["--lang", request["lang"]]
    return " ".join(shlex.quote(part) for part in parts)


def _meta_options(state: _State) -> Dict[str, Any]:
    """The options the form offers: each number with its default and bounds."""
    numbers = {
        name: {"default": DEFAULTS[name], "min": low, "max": high}
        for name, (low, high) in LIMITS.items()
    }
    return {
        "numbers": numbers,
        "flags": list(FLAGS) + (["active"] if state.allow_active else []),
        "ports": list(SUGGESTED_PORTS),
        "max_targets": MAX_TARGETS,
        "max_dns_servers": MAX_DNS_SERVERS,
        "active_allowed": state.allow_active,
    }


def _trust_roots(state: _State) -> int:
    """How many roots the scans validate chains against (0 with trust off)."""
    if state.trust_roots is None:
        state.trust_roots = 0 if state.no_trust else len(load_trust_store(state.ca_bundle))
    return state.trust_roots


def _settings(state: _State) -> List[Dict[str, Any]]:
    """MAIL: what this deployment decided for every scan.

    Chain validation is on only when the store holds roots: a store that comes
    out empty (no system bundle, a CA_BUNDLE that names no file or no
    certificate) validates no chain -- each scan then reports trust as not
    measured -- and is shown as its own state, never as on. The scanner loads the store at each
    scan; here it is counted once, the first time the page asks.
    """
    roots = _trust_roots(state)
    trust = _setting(
        "chain_validation", bool(roots), CA_BUNDLE_VAR, NO_TRUST_VAR,
        source="none" if state.no_trust else "bundle" if state.ca_bundle else "system",
        roots=roots,
    )
    if not state.no_trust and not roots:
        trust["state"] = "empty"
    return [
        # On, the form offers the active probes as one more option; off, it does not.
        _setting("active_probes", state.allow_active, ALLOW_ACTIVE_VAR),
        trust,
        _setting("block_private", state.block_private, BLOCK_PRIVATE_VAR),
        _setting("token", bool(state.token), TOKEN_VAR),
    ]


def _meta_profiles(language: str) -> List[Dict[str, str]]:
    """The profiles the form offers, each summary in the language of the request (C-17)."""
    return [
        {
            "id": profile.id,
            "name": profile.name,
            "authority": profile.authority_for(language),
            "edition": profile.edition_for(language),
            "summary": profile.summary_for(language),
        }
        for _profile_id, profile in sorted(_load_profiles()[0].items())
    ]


# =========================================================================== #
# COMMON -- the server's settings, and why a target could not be scanned       #
# =========================================================================== #


def _setting(setting_id: str, on: bool, *env: str, **extra: Any) -> Dict[str, Any]:
    """One setting of this deployment, as the page lists it under «Server settings».

    Its id (the page names it and explains what it means for a scan), its state
    and the environment variables the administrator changes it with -- the real
    names this module reads, so the page can never point at one that does not
    exist. Shown, never offered: the form has no way to change it.
    """
    return {"id": setting_id, "state": "on" if on else "off", "env": list(env), **extra}


def _unreachable_reason(error: str, t: Translator) -> str:
    """Why a service could not be scanned, in ``t``'s language ("" when it does not say):
    the very words of the reports (:func:`common.system_error_text`, rule 40)."""
    return system_error_text(error, t) if error else ""


# =========================================================================== #
# COMMON -- running a job, the metadata, the handler                           #
# =========================================================================== #


def _launch(state: _State, job: Job, work: Any) -> None:
    """Run ``work()`` (the scan) on a daemon thread and file its report on the job."""

    def _run() -> None:
        try:
            job.report = work()
            job.status = "timeout" if job.cancel.is_set() else "done"
        except Exception as exc:  # the net under a scan that blew up
            job.status = "error"
            job.error = str(exc) or exc.__class__.__name__
        finally:
            state.release()

    try:
        threading.Thread(target=_run, daemon=True).start()
    except BaseException as err:
        # start() can raise (thread/memory exhaustion). Without this the slot
        # reserved above would leak, and eight leaks wedge the service until a
        # restart. Give it back and drop the job, then let it become a 503.
        state.release()
        state.remove(job.id)
        raise TooBusyError("web.err.no_capacity") from err


def _meta(state: _State, language: str) -> Dict[str, Any]:
    t = _translator(language)
    return {
        "tool": PRODUCT_NAME,
        "version": __version__,
        "languages": list(LANGUAGES),
        "formats": [
            {"id": name, "extension": EXTENSIONS[name], "description": t(f"web.fmt.{name}")}
            for name in ["console", *sorted(n for n in FORMATS if n != "console")]
        ],
        "profiles": [
            # 'all' first, and synthetic: it is a choice the form offers, not
            # a standard, and without it the only way to measure everything
            # would be ticking every box.
            {
                "id": "all",
                "name": t("web.profile.all_name"),
                "authority": "",
                "edition": "",
                "summary": "",
            },
            *_meta_profiles(language),
        ],
        "options": _meta_options(state),
        "settings": _settings(state),
        # The common cap of every list (reporting.common.LIST_LIMIT): the page cuts its own
        # lists -- the session history's targets -- with it.
        "list_limit": LIST_LIMIT,
        # Its "and N more", in this language, for the page to fill in: the same sentence
        # (rep.val.and_more) every report and every summary list ends with.
        "and_more": t("rep.val.and_more", n="{n}"),
    }


def _make_handler(state: _State, page: bytes) -> type:
    class Handler(BaseHTTPRequestHandler):
        server_version = f"{PRODUCT_NAME}-web/{__version__}"
        protocol_version = "HTTP/1.1"
        #: A slow client must not pin a thread forever (a slow-loris hedge; the
        #: real edge protection is a reverse proxy, documented in server.py).
        timeout = 30

        def version_string(self) -> str:
            return self.server_version  # not the Python version too; free fingerprint

        # -- the request deadline (a slow-loris client) ----------------- #

        def handle_one_request(self) -> None:
            # From now until the request is read, the connection is "waiting": it has
            # REQUEST_SECONDS in all, and counts against MAX_WAITING_CONNECTIONS.
            self.server.waiting(self.connection)  # type: ignore[attr-defined]
            try:
                super().handle_one_request()
            finally:
                self.server.served(self.connection)  # type: ignore[attr-defined]

        def _request_read(self) -> None:
            """The whole request is in: it is no longer waiting, and the deadline is off."""
            self.server.served(self.connection)  # type: ignore[attr-defined]

        def log_message(self, format: str, *args: Any) -> None:
            pass  # a scan target in every access-log line helps nobody

        # -- plumbing --------------------------------------------------- #

        def _send(self, code: int, body: bytes, content_type: str,
                  extra: Optional[Dict[str, str]] = None, head: bool = False) -> None:
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            for name, value in {**_SECURITY_HEADERS, **(extra or {})}.items():
                self.send_header(name, value)
            self.end_headers()
            if not head:
                self.wfile.write(body)

        def _json(self, code: int, payload: Dict[str, Any]) -> None:
            self._send(code, json.dumps(payload).encode("utf-8"),
                       "application/json; charset=utf-8")

        def _refuse(self, error: WebError, language: str) -> None:
            self._json(error.http_status, _error_payload(error, language))

        def _language(self, params: Dict[str, str], body: Any = None) -> str:
            asked = body.get("lang") if isinstance(body, dict) else None
            return _pick_language(
                asked, params.get("lang"), _accept_language(self.headers.get("Accept-Language"))
            )

        def _authorised(self, language: str) -> bool:
            if not state.token:
                return True
            # Constant time and on bytes: a plain == leaks the token one
            # character at a time; compare_digest on str crashes on non-ASCII.
            if _token_matches(self.headers.get("X-Auth-Token", ""), state.token):
                return True
            error = WebError("web.err.unauthorised")
            error.http_status = 401
            self._refuse(error, language)
            return False

        def _path_and_query(self) -> Tuple[str, Dict[str, str]]:
            from urllib.parse import unquote

            path, _, query = self.path.partition("?")
            params = {}
            for pair in query.split("&"):
                name, _, value = pair.partition("=")
                if name:
                    params[name] = unquote(value)
            return path, params

        def _job(self, job_id: str, language: str) -> Optional[Job]:
            job = state.get(job_id)
            if job is None:
                error = WebError("web.err.no_such_scan", n=MAX_JOBS)
                error.http_status = 404
                self._refuse(error, language)
            return job

        def _not_found(self, language: str) -> None:
            error = WebError("web.err.not_found")
            error.http_status = 404
            self._refuse(error, language)

        # -- routes ----------------------------------------------------- #

        def _static(self, path: str, head: bool) -> bool:
            """The two routes outside the API: the page and the health probe."""
            if path in ("/", "/index.html"):
                self._send(200, page, "text/html; charset=utf-8", head=head)
                return True
            if path == "/healthz":
                self._send(200, b"ok\n", "text/plain; charset=utf-8", head=head)
                return True
            return False

        def do_HEAD(self) -> None:
            self._request_read()
            path, _params = self._path_and_query()
            if self._static(path, head=True):
                return
            self._send(404, b"", "text/plain; charset=utf-8", head=True)

        def do_GET(self) -> None:
            self._request_read()
            path, params = self._path_and_query()
            if self._static(path, head=False):
                return
            language = self._language(params)
            if not path.startswith("/api/"):
                self._not_found(language)
                return
            if not self._authorised(language):
                return
            if path == "/api/meta":
                try:
                    self._json(200, _meta(state, language))
                except WebError as exc:
                    self._refuse(exc, language)
                return
            parts = path.split("/")  # '', 'api', 'scan', <id>[, 'report' | 'view']
            if len(parts) == 4 and parts[2] == "scan":
                job = self._job(parts[3], language)
                if job is not None:
                    self._json(200, job.as_status(language))
                return
            if len(parts) == 5 and parts[2] == "scan" and parts[4] in ("report", "view"):
                job = self._job(parts[3], language)
                if job is None:
                    return
                if job.report is None:
                    error = WebError("web.err.not_ready", status=job.status)
                    error.http_status = 409
                    self._refuse(error, language)
                    return
                report_language = _pick_language(params.get("lang"), job.language)
                if parts[4] == "view":
                    self._send(200, _render_view(job, report_language),
                               "text/html; charset=utf-8", _VIEW_HEADERS)
                    return
                name = params.get("format", "console")
                try:
                    body = _render_job(job, name, report_language)
                except WebError as exc:
                    self._refuse(exc, language)
                    return
                filename = f"{TOOL_SLUG}-{job.id}{EXTENSIONS[name]}"
                self._send(200, body, _CONTENT_TYPES[name], {
                    "Content-Disposition": f'attachment; filename="{filename}"',
                })
                return
            self._not_found(language)

        def do_POST(self) -> None:
            path, params = self._path_and_query()
            language = self._language(params)
            if path != "/api/scan":
                self._not_found(language)
                return
            if not self._authorised(language):
                # The body was not read: on a keep-alive socket the next request
                # would be parsed starting mid-body. Close instead of desyncing.
                self.close_connection = True
                return
            try:
                length = _body_length(self.headers.get("Content-Length"))
            except WebError as exc:
                self.close_connection = True  # body unread; same desync hazard
                self._refuse(exc, language)
                return
            if length > MAX_BODY_BYTES:
                # Do not read the oversized body: reject and drop the connection
                # rather than allocate it or leave it half-read for the next
                # request on a keep-alive socket to trip over.
                self.close_connection = True
                error = WebError("web.err.body_too_large", cap=MAX_BODY_BYTES)
                error.http_status = 413
                self._refuse(error, language)
                return
            raw = self.rfile.read(length) if length else b""
            self._request_read()
            try:
                body = load_json(raw.decode("utf-8") or "null")
            except (ValueError, RecursionError) as exc:
                # ValueError covers JSONDecodeError, UnicodeDecodeError and a number too
                # long to read; RecursionError is deeply nested JSON, well under the size
                # cap. Said in the reader's words, never Python's (R21).
                self._refuse(WebError("web.err.bad_json", detail=file_reason(exc)), language)
                return
            language = self._language(params, body)
            try:
                job = _start_scan(state, _parse_request(body))
            except WebError as exc:
                self._refuse(exc, language)
                return
            self._json(202, {"id": job.id})

    return Handler


class _BoundedServer(ThreadingHTTPServer):
    """A ThreadingHTTPServer that will not spawn more than MAX_CONNECTIONS
    handler threads at once.

    ``http.server`` starts a thread per connection, before any auth runs, so
    without this a flood of open sockets exhausts threads and file descriptors
    anonymously -- the one dimension the token cannot guard. Excess connections
    are closed at once instead of queued, so a slow flood cannot bank them. The
    reverse proxy remains the real edge; this is the in-process floor.
    """

    daemon_threads = True
    state: _State

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        #: The connections waiting for their request, oldest first, each with the timer that
        #: cuts it at REQUEST_SECONDS.
        self._waiting: OrderedDict[Any, threading.Timer] = OrderedDict()
        self._waiting_lock = threading.Lock()

    def waiting(self, connection: Any) -> None:
        """``connection`` is waiting for a request: start its deadline, and past
        :data:`MAX_WAITING_CONNECTIONS` cut the one that has waited longest."""
        timer = threading.Timer(REQUEST_SECONDS, self._cut, (connection,))
        timer.daemon = True
        with self._waiting_lock:
            self._waiting[connection] = timer
            oldest = (next(iter(self._waiting))
                      if len(self._waiting) > MAX_WAITING_CONNECTIONS else None)
        timer.start()
        if oldest is not None:
            self._cut(oldest)

    def served(self, connection: Any) -> None:
        """``connection`` sent its whole request (or is done): no deadline any more."""
        with self._waiting_lock:
            timer = self._waiting.pop(connection, None)
        if timer is not None:
            timer.cancel()

    def _cut(self, connection: Any) -> None:
        """End a connection that did not send its request in time: shutting it down makes the
        handler's blocked read return at once, and the handler then ends (freeing its slot)."""
        self.served(connection)
        with contextlib.suppress(OSError):  # already closed by the client
            connection.shutdown(socket.SHUT_RDWR)

    def handle_error(self, request: Any, client_address: Any) -> None:
        """A client that went away (or that :meth:`_cut` ended) is not an error of the server:
        no traceback on standard error for it. Anything else is reported as before."""
        if isinstance(sys.exc_info()[1], OSError):
            return
        super().handle_error(request, client_address)

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._slots.acquire(blocking=False):
            self.close_request(request)  # over capacity: drop it, do not queue
            return
        super().process_request(request, client_address)

    def shutdown_request(self, request: Any) -> None:
        # Runs in the handler thread's finally, once per accepted connection --
        # exactly the ones that acquired a slot, so releases balance acquires.
        try:
            super().shutdown_request(request)
        finally:
            self._slots.release()

    def server_close(self) -> None:
        super().server_close()


def create_server(host: str, port: int) -> ThreadingHTTPServer:
    """Build the configured server (not yet serving); tests drive it directly."""
    token = os.environ.get(TOKEN_VAR, "")
    plugin_dirs = [
        Path(part) for part in os.environ.get(PLUGIN_VAR, "").split(os.pathsep) if part
    ]
    plugins, problems = load_plugins(plugin_dirs or None)
    for problem in problems:
        print(f"warning: plugin not loaded: {problem}")
    no_trust = _is_truthy(os.environ.get(NO_TRUST_VAR, ""))
    ca_bundle = os.environ.get(CA_BUNDLE_VAR, "").strip() or None
    block_private = _is_truthy(os.environ.get(BLOCK_PRIVATE_VAR, ""))
    state = _State(
        token=token, plugins=tuple(plugins), block_private=block_private,
        ca_bundle=ca_bundle, no_trust=no_trust,
        allow_active=_is_truthy(os.environ.get(ALLOW_ACTIVE_VAR, "")),
    )
    if not no_trust and not _trust_roots(state):
        # A store with no root (a CA bundle that names no file or no certificate,
        # no system bundle) judges no chain: every certificate's trust is then not
        # measured and each scan says so. Say it where the operator looks first,
        # as the page says it to whoever scans.
        print("warning: the CA store has no certificate; no chain will be validated")
    # Read once: the page is part of the release, and a probe or a reload must
    # not cost a disk read each time.
    server = _BoundedServer((host, port), _make_handler(state, _PAGE.read_bytes()))
    server.state = state  # the job store, for whoever holds the server (the tests)
    return server


def _is_truthy(value: str) -> bool:
    return value.strip().lower() in ("1", "true", "yes", "on")


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog=f"python -m {__package__}",
        description=f"Web front end for {PRODUCT_NAME} (same scan, same reports).",
    )
    parser.add_argument("--host", default="127.0.0.1",
                        help="bind address (default: %(default)s; 0.0.0.0 in a container)")
    parser.add_argument("--port", type=int, default=DEFAULT_WEB_PORT,
                        help="listen port (default: %(default)s)")
    args = parser.parse_args(argv)

    # Open by default: with no token anyone who can reach the port uses it, on
    # any interface -- that is the frictionless local deployment. Setting a token
    # is the switch that closes it; the internet-exposure guidance lives in the
    # docs, not in a startup nag.
    guard = "token required" if os.environ.get(TOKEN_VAR) else "open — no token"
    server = create_server(args.host, args.port)
    print(f"{PRODUCT_NAME} web {__version__} on http://{args.host}:{args.port}/  [{guard}]")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0
