"""A small web front end over the same scan the command line runs.

An ADDITIONAL way in, not a replacement: the page collects the same targets the
CLI takes, the scan is the same ``scan()``, and the report is the same
``render()`` -- downloadable in every format the tool defines. Zero dependencies,
like everything else here: the server is ``http.server`` from the standard
library.

Run it with::

    python -m mail_server_checker.web [--host 127.0.0.1] [--port 8461]

Configuration is by environment, the way containers expect, not through web forms:

- **Access token** (optional): set ``MAIL_SERVER_CHECKER_WEB_TOKEN`` and every
  ``/api/*`` request must carry it (``X-Auth-Token``, constant-time compare).
  Unset -- the default -- the API is OPEN: anyone who reaches the port uses it, on
  any interface. That is the frictionless shape on a trusted LAN; the token is the
  one switch that closes it. For internet exposure pair it with the private-target
  filter and a TLS-terminating reverse proxy.
- **Refuse internal targets**: set ``MAIL_SERVER_CHECKER_WEB_BLOCK_PRIVATE=1`` and
  a target that resolves to a private, loopback, link-local or reserved address is
  turned away. Best effort (a name can rebind between the check and the scan); the
  hard guarantee is network egress control.

Security posture: the web layer caps every dimension an anonymous caller could
inflate -- body size, target count, timeout and the scans running at once -- and
sends ``nosniff``, ``X-Frame-Options: DENY``, a strict CSP and ``no-referrer``;
reports download as attachments. Scanning arbitrary hosts IS the function, so an
open deployment is an SSRF machine: gate it with the token, the filter and network
placement. ``http.server`` is a basic server, not a hardened edge -- for the open
internet put it behind a reverse proxy.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import tempfile
import threading
from collections import OrderedDict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .. import PRODUCT_NAME, __version__
from ..i18n import DEFAULT_LANGUAGE, Translator
from ..messages import MESSAGES
from ..models import MailScanReport
from ..plugins import Plugin, load_plugins
from ..reporting import FORMATS, extension, render
from ..scanner import scan
from ..targets import TargetError, build_targets, parse_ports

__all__ = ["create_server", "main"]

TOKEN_VAR = "MAIL_SERVER_CHECKER_WEB_TOKEN"
BLOCK_PRIVATE_VAR = "MAIL_SERVER_CHECKER_WEB_BLOCK_PRIVATE"

#: Finished jobs kept for download; oldest evicted beyond this.
MAX_JOBS = 64
#: Largest request body accepted before it is read.
MAX_BODY_BYTES = 2 * 1024 * 1024
#: Most targets one request may ask for.
MAX_TARGETS = 2048
#: Scans allowed to run at once across all callers; past this the answer is 503.
MAX_RUNNING_JOBS = 8
#: Handler threads (TCP connections) allowed at once; a connection is accepted
#: before auth runs, so this is the one dimension the token cannot guard.
MAX_CONNECTIONS = 64
#: Upper bound on the timeout knob, lower than the CLI's: a shared form is not an
#: operator tuning their own machine.
_TIMEOUT_LIMITS = (0.1, 120.0)

_PAGE = Path(__file__).with_name("page.html")

_CONTENT_TYPES = {
    "console": "text/plain; charset=utf-8",
    "text": "text/plain; charset=utf-8",
    "json": "application/json; charset=utf-8",
    "sarif": "application/json; charset=utf-8",
    "csv": "text/csv; charset=utf-8",
}


class Job:
    """One scan: its progress while running, its report when done."""

    def __init__(self, total: int) -> None:
        self.id = secrets.token_urlsafe(8)
        self.total = total
        self.done = 0
        self.status = "running"
        self.error = ""
        self.report: Optional[MailScanReport] = None
        self.rendered: Dict[str, bytes] = {}

    def as_status(self) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "id": self.id,
            "status": self.status,
            "done": self.done,
            "total": self.total,
        }
        if self.status == "error":
            payload["error"] = self.error
        if self.report is not None:
            payload["summary"] = _summary_payload(self.report)
        return payload


#: Grade scale, best first (matches data/algorithms.json). A multi-character top grade ("A+")
#: is why the worst-of below cannot rank by a single-string substring index.
_GRADE_ORDER = ("A+", "A", "B", "C", "D", "E", "F")


def _grade_rank(grade: str) -> int:
    return _GRADE_ORDER.index(grade) if grade in _GRADE_ORDER else len(_GRADE_ORDER)


def _summary_payload(report: MailScanReport) -> Dict[str, Any]:
    """The overview the page shows when a scan finishes."""
    endpoints = [endpoint for result in report.results for endpoint in result.endpoints]
    graded = [endpoint.grade for endpoint in endpoints if endpoint.grade]
    return {
        "targets": len(report.results),
        "endpoints": len(endpoints),
        "worst_grade": max(graded, key=_grade_rank) if graded else "",
        "findings": sum(len(result.findings) for result in report.results)
        + sum(len(endpoint.findings) for endpoint in endpoints),
    }


class TooBusyError(Exception):
    """Raised when the concurrent-scan ceiling is reached; becomes a 503."""


class _State:
    """What the handler needs beyond the request: jobs and configuration."""

    def __init__(
        self, token: str, block_private: bool, plugins: Tuple[Plugin, ...] = ()
    ) -> None:
        self.token = token
        self.block_private = block_private
        self.plugins = plugins
        """The detection plugins to run on each scan; loaded once at startup."""
        self.jobs: OrderedDict[str, Job] = OrderedDict()
        self.running = 0
        self.lock = threading.Lock()

    def reserve(self) -> None:
        with self.lock:
            if self.running >= MAX_RUNNING_JOBS:
                raise TooBusyError(f"{MAX_RUNNING_JOBS} scans already running; try again shortly")
            self.running += 1

    def release(self) -> None:
        with self.lock:
            self.running = max(0, self.running - 1)

    def add(self, job: Job) -> None:
        with self.lock:
            self.jobs[job.id] = job
            while len(self.jobs) > MAX_JOBS:
                self.jobs.popitem(last=False)

    def get(self, job_id: str) -> Optional[Job]:
        with self.lock:
            return self.jobs.get(job_id)

    def remove(self, job_id: str) -> None:
        with self.lock:
            self.jobs.pop(job_id, None)


def _parse_request(body: Dict[str, Any]) -> Dict[str, Any]:
    """Validate the scan request into plain values, or raise ValueError."""
    if not isinstance(body, dict):
        raise ValueError("the request body must be a JSON object")

    targets = body.get("targets", [])
    if not isinstance(targets, list) or any(not isinstance(item, str) for item in targets):
        raise ValueError("'targets' must be a list of strings")
    targets = [item.strip() for item in targets if item.strip()]
    if len(targets) > MAX_TARGETS:
        raise ValueError(f"'targets' has {len(targets)} entries; at most {MAX_TARGETS} allowed")

    inventory = body.get("inventory", "")
    if not isinstance(inventory, str):
        raise ValueError("'inventory' must be text")
    if inventory.count("\n") + 1 > MAX_TARGETS:
        raise ValueError(f"the inventory has more than {MAX_TARGETS} lines")
    if not targets and not inventory.strip():
        raise ValueError("nothing to scan: give at least one target or an inventory")

    low, high = _TIMEOUT_LIMITS
    timeout = body.get("timeout", 6.0)
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise ValueError("'timeout' must be a number")
    if not (low <= timeout <= high):
        raise ValueError(f"'timeout' must be between {low} and {high}")

    return {
        "targets": targets,
        "inventory": inventory,
        "ports": _ports(body),
        "timeout": float(timeout),
    }


def _ports(body: Dict[str, Any]) -> List[int]:
    """The default port(s) for hosts that name none (the CLI's ``-p``), or empty."""
    value = body.get("port")
    if value is None or value == "":
        return []
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        raise ValueError("'port' must be a port number or a comma-separated list")
    try:
        return parse_ports(str(value))
    except TargetError as exc:
        raise ValueError(str(exc)) from exc


def _body_length(header_value: Optional[str]) -> int:
    try:
        length = int(header_value or 0)
    except ValueError:
        raise ValueError("invalid Content-Length") from None
    if length < 0:
        raise ValueError("invalid Content-Length")
    return length


def _is_private_address(address: str) -> bool:
    import ipaddress

    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def _refuse_private_targets(targets: List[Any]) -> None:
    """Refuse any target that resolves to an internal address (best effort)."""
    import socket

    for target in targets:
        port = target.ports[0] if target.ports else 25
        try:
            infos = socket.getaddrinfo(target.host, port, proto=socket.IPPROTO_TCP)
        except socket.gaierror:
            continue
        for info in infos:
            if _is_private_address(str(info[4][0])):
                raise ValueError(
                    f"target '{target.host}' resolves to a private or reserved "
                    "address, which this deployment refuses to scan"
                )


def _start_scan(state: _State, request: Dict[str, Any]) -> Job:
    """Build everything the scan needs and launch it on its own thread."""
    files: List[Path] = []
    inventory_path = ""
    if request["inventory"].strip():
        handle, inventory_path = tempfile.mkstemp(suffix=".txt", prefix="msc-web-")
        os.close(handle)
        try:
            Path(inventory_path).write_text(request["inventory"], encoding="utf-8")
        except OSError:
            os.unlink(inventory_path)
            raise ValueError("could not stage the inventory") from None
        files = [Path(inventory_path)]
    try:
        targets, errors = build_targets(request["targets"], files, request["ports"])
    finally:
        if inventory_path:
            os.unlink(inventory_path)
    if errors:
        if inventory_path:
            errors = [error.replace(inventory_path, "inventory") for error in errors]
        raise ValueError("; ".join(errors))
    if not targets:
        raise ValueError("nothing to scan: no valid target survived parsing")
    if len(targets) > MAX_TARGETS:
        raise ValueError(f"more than {MAX_TARGETS} targets in total")
    if state.block_private:
        _refuse_private_targets(targets)

    job = Job(total=len(targets))
    state.reserve()
    state.add(job)

    def _run() -> None:
        try:
            job.report = scan(targets, timeout=request["timeout"], plugins=state.plugins)
            job.done = job.total
            job.status = "done"
        except Exception as exc:
            job.status = "error"
            job.error = str(exc)
        finally:
            state.release()

    try:
        threading.Thread(target=_run, daemon=True).start()
    except BaseException as exc:
        state.release()
        state.remove(job.id)
        raise TooBusyError("could not start the scan; the server is out of capacity") from exc
    return job


def _render_job(job: Job, output_format: str) -> bytes:
    if output_format not in FORMATS:
        raise ValueError(f"unknown format '{output_format}'; valid: {', '.join(sorted(FORMATS))}")
    cached = job.rendered.get(output_format)
    if cached is not None:
        return cached
    assert job.report is not None  # guarded by the caller
    translator = Translator(DEFAULT_LANGUAGE, MESSAGES)
    body = render(job.report, output_format, translator).encode("utf-8")
    job.rendered[output_format] = body
    return body


def _meta() -> Dict[str, Any]:
    return {
        "tool": PRODUCT_NAME,
        "version": __version__,
        "formats": ["console", *sorted(name for name in FORMATS if name != "console")],
    }


_SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
        "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    ),
}


def _make_handler(state: _State) -> type:
    class Handler(BaseHTTPRequestHandler):
        server_version = f"{PRODUCT_NAME}-web/{__version__}"
        protocol_version = "HTTP/1.1"
        timeout = 30

        def version_string(self) -> str:
            return self.server_version

        def log_message(self, format: str, *args: Any) -> None:
            pass

        def _send(
            self, code: int, body: bytes, content_type: str, extra: Optional[Dict[str, str]] = None
        ) -> None:
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            for name, value in _SECURITY_HEADERS.items():
                self.send_header(name, value)
            for name, value in (extra or {}).items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, code: int, payload: Dict[str, Any]) -> None:
            self._send(code, json.dumps(payload).encode("utf-8"), "application/json; charset=utf-8")

        def _authorised(self) -> bool:
            if not state.token:
                return True
            supplied = self.headers.get("X-Auth-Token", "")
            # Compare as bytes: secrets.compare_digest raises TypeError on a non-ASCII str, and
            # HTTP headers are latin-1 decoded, so a token header with a high byte would otherwise
            # crash the handler mid-request instead of simply failing authentication.
            if secrets.compare_digest(supplied.encode("utf-8", "surrogateescape"),
                                      state.token.encode("utf-8", "surrogateescape")):
                return True
            self._json(401, {"error": "missing or wrong X-Auth-Token"})
            return False

        def _path_and_query(self) -> Tuple[str, Dict[str, str]]:
            path, _, query = self.path.partition("?")
            params = {}
            for pair in query.split("&"):
                name, _, value = pair.partition("=")
                if name:
                    params[name] = value
            return path, params

        def do_GET(self) -> None:  # http.server dispatch name
            path, params = self._path_and_query()
            if path in ("/", "/index.html"):
                self._send(200, _PAGE.read_bytes(), "text/html; charset=utf-8")
                return
            if not path.startswith("/api/"):
                self._json(404, {"error": "not found"})
                return
            if not self._authorised():
                return
            if path == "/api/meta":
                self._json(200, _meta())
                return
            parts = path.split("/")  # '', 'api', 'scan', <id>[, 'report']
            if len(parts) == 4 and parts[2] == "scan":
                job = state.get(parts[3])
                if job is None:
                    self._json(404, {"error": "no such scan"})
                    return
                self._json(200, job.as_status())
                return
            if len(parts) == 5 and parts[2] == "scan" and parts[4] == "report":
                job = state.get(parts[3])
                if job is None:
                    self._json(404, {"error": "no such scan"})
                    return
                if job.report is None:
                    self._json(409, {"error": f"scan is {job.status}; no report yet"})
                    return
                name = params.get("format", "console")
                try:
                    body = _render_job(job, name)
                except ValueError as exc:
                    self._json(400, {"error": str(exc)})
                    return
                filename = f"scan-{job.id}.{extension(name)}"
                self._send(
                    200,
                    body,
                    _CONTENT_TYPES.get(name, "text/plain; charset=utf-8"),
                    {"Content-Disposition": f'attachment; filename="{filename}"'},
                )
                return
            self._json(404, {"error": "not found"})

        def do_POST(self) -> None:  # http.server dispatch name
            path, _params = self._path_and_query()
            if path != "/api/scan":
                self._json(404, {"error": "not found"})
                return
            if not self._authorised():
                self.close_connection = True
                return
            try:
                length = _body_length(self.headers.get("Content-Length"))
            except ValueError as exc:
                self.close_connection = True
                self._json(400, {"error": str(exc)})
                return
            if length > MAX_BODY_BYTES:
                self.close_connection = True
                self._json(413, {"error": f"request body over {MAX_BODY_BYTES} bytes"})
                return
            raw = self.rfile.read(length) if length else b""
            try:
                request = _parse_request(json.loads(raw.decode("utf-8") or "null"))
                job = _start_scan(state, request)
            except (ValueError, json.JSONDecodeError, UnicodeDecodeError, RecursionError) as exc:
                self._json(400, {"error": str(exc) or exc.__class__.__name__})
                return
            except TooBusyError as exc:
                self._json(503, {"error": str(exc)})
                return
            self._json(202, {"id": job.id})

    return Handler


class _BoundedServer(ThreadingHTTPServer):
    """A ThreadingHTTPServer that will not spawn more than MAX_CONNECTIONS handler
    threads at once: a connection is accepted before auth runs, so without this a
    flood of open sockets exhausts threads and FDs anonymously."""

    daemon_threads = True

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._slots = threading.BoundedSemaphore(MAX_CONNECTIONS)

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._slots.acquire(blocking=False):
            self.close_request(request)
            return
        super().process_request(request, client_address)

    def shutdown_request(self, request: Any) -> None:
        try:
            super().shutdown_request(request)
        finally:
            self._slots.release()


def _is_truthy(value: str) -> bool:
    return value.strip().lower() in ("1", "true", "yes", "on")


def create_server(host: str, port: int) -> ThreadingHTTPServer:
    """Build the configured server (not yet serving); tests drive it directly."""
    plugins, _problems = load_plugins()  # the built-in detections; safe loader, never raises
    state = _State(
        token=os.environ.get(TOKEN_VAR, ""),
        block_private=_is_truthy(os.environ.get(BLOCK_PRIVATE_VAR, "")),
        plugins=tuple(plugins),
    )
    return _BoundedServer((host, port), _make_handler(state))


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m mail_server_checker.web",
        description="Web front end for mailServerChecker (same scan, same reports).",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="bind address (default: %(default)s; 0.0.0.0 in a container)",
    )
    parser.add_argument("--port", type=int, default=8461, help="listen port (default: %(default)s)")
    args = parser.parse_args(argv)

    guard = "token required" if os.environ.get(TOKEN_VAR) else "OPEN - no token"
    server = create_server(args.host, args.port)
    print(f"{PRODUCT_NAME} web {__version__} on http://{args.host}:{args.port}/  [{guard}]")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0
