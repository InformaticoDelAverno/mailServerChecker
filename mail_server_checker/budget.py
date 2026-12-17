"""The network layer of a scan: every socket, every name resolution, their limits, and the
record of what could not be measured.

**One layer.** Every TCP connection (:func:`connect`, and :func:`open_connection` for a probe
that reaches TLS through a STARTTLS dialogue), every UDP datagram socket (:func:`datagram`,
the DNS queries) and every resolution of a name to addresses (:func:`resolve`) of the scanner
goes through this module; nothing else in the package opens a socket or resolves a name (a
test reads the source tree and fails if something does). That is what makes the limits below
hold for ALL of a scan -- the plaintext dialogues, ManageSieve, the DNS over UDP and TCP, the
HTTP clients of MTA-STS, OCSP and the CRLs -- and the deployment's address filter
(:mod:`egress`) too: the layer resolves the name itself, refuses it when the filter refuses
any of its addresses, and connects to the address it checked, never to the name again (which
a second resolution could answer differently: DNS rebinding).

**Names.** With ``--dns-server`` a name is resolved by that server, through the tool's own DNS
client (A and AAAA, under the same limits), so the scan connects to the address the report
describes (FCrDNS, MX-PRIVATE-IP, DANE) and an internal name never reaches the system
resolver. Without it the system resolver is asked, with a time limit of its own: the call is
waited for, never trusted to end.

**Limits.** A per-``recv`` timeout bounds silence, not a server that talks slowly: one byte a
second, under any timeout, held a dialogue, a handshake or a DNS answer for hours. So every
socket also has a waiting **allowance**, and so does every service and every target's domain
checks (:func:`limit`):

- each **connection** may wait for the server at most :func:`connection_seconds` in all,
  however the bytes trickle in; outside any limit too (a direct call, a tool);
- each **service** and each target's **domain checks** may wait :func:`service_seconds` and
  :func:`domain_seconds` in all; once spent, nothing new is opened and nothing more is read --
  what was left is reported as not measured, never as absent;
- a whole scan can be **cancelled** (:func:`set_cancel`), which the web front end and the MCP
  server do when a job reaches its own time limit: every wait ends within one timeout.

The allowances count the time spent **waiting for the server** -- blocked dialling, resolving,
sending or reading -- not the clock on the wall. A hostile server can stretch the waiting; it
cannot stretch this process's own work (the pure-Python cryptography, the wait for a CPU when
many targets are scanned at once on a loaded machine), and counting the clock instead cut the
last probes of a healthy server scanned on a busy machine and reported it incomplete. The
pauses between retries are not waiting for the server either; they are few and bounded.

Every connection carries at most :data:`MAX_CONNECTION_BYTES`, every run of a probe at most
:data:`MAX_PROBE_BYTES` over all its connections, and every datagram is read into at most
:data:`MAX_DATAGRAM_BYTES`.

**What could not be measured.** A server that limits its connections (Stalwart's 5 a second,
James's per-address cap, Exim's ``smtp_accept_max``) answers the excess with a reset, a 421 or
silence; read as "not supported", the class it interrupted came back empty and the grade went
UP. So every probe that opens a connection runs through :func:`measure` (the :func:`probe`
decorator): the layer notes each failure of the network it sees on the way -- a connection that
could not be opened, a reset, a cut, a deadline -- and :func:`measure` runs the probe again
after a pause (:data:`RETRY_PAUSES`). When it still fails, what it measures is written down
under the current :func:`phase` (``protocols``, ``ciphers``, ``groups``, ``signatures``,
``features``, ``certificate``, ``starttls``, ``active``) and the scanner turns that list into
:attr:`EndpointResult.unmeasured` and ``incomplete``, which make the verdict ``unknown`` at best
and the run exit 3.

A **reset** is a cut, never an answer, however often it repeats: a limiter, a middlebox or a
broken path resets, and a reset that came back as "not offered" raised the grade (a proxy that
reset only the probe offering SHA-1 turned an F into an A+). The one exception is a probe that
declares a server may refuse it that way (:func:`resets_may_refuse`): the version and
cipher-suite hellos, which some stacks reset (OpenSSL 1.0.2 an SSL 2.0 hello it does not speak,
Schannel a disabled version). There a reset before any byte is ambiguous, like a connection the
server **closed** in order (end of stream) after the ClientHello, before a single byte. When
that is all that went wrong, after its retry the server is asked the **control** question -- a
ClientHello it accepted before (:func:`set_control`): if it still answers, the close was its
answer to this probe; if not, the probe was lost. A probe that opens a connection outside
:func:`measure` while a limit is active is a bug, and is refused at once.

Everything is per thread: the web runs several scans at once, and a scan runs several targets
on a pool (each worker is handed the caller's cancellation, see ``scanner.scan``). With no
:func:`limit` active the helpers do what they did before -- one attempt, no retries -- with only
the connection's own allowance, so a direct call (a test, a tool) cannot hang either.
"""

from __future__ import annotations

import functools
import ipaddress
import socket
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple, TypeVar, cast

from . import egress

__all__ = [
    "Budget",
    "TimeLimitError",
    "answers_in_silence",
    "cancellation",
    "clamp",
    "connect",
    "connection_seconds",
    "current",
    "datagram",
    "domain_seconds",
    "limit",
    "mark_answered",
    "measure",
    "note_failure",
    "note_lost",
    "open_connection",
    "phase",
    "probe",
    "resolve",
    "service_seconds",
    "set_cancel",
    "set_control",
    "set_name_lookup",
]

T = TypeVar("T")
F = TypeVar("F", bound=Callable[..., Any])

#: How a connection is opened: ``(address, timeout) -> socket``, the shape of
#: ``socket.create_connection`` (and of the STARTTLS connectors).
Opener = Callable[[Tuple[str, int], float], socket.socket]

#: Resolves a name to its addresses with the configured DNS servers (``--dns-server``):
#: ``(name, timeout) -> (addresses, error)``, or ``None`` when no server is configured and the
#: system resolver is to be asked. Registered by :mod:`dns` (see :func:`set_name_lookup`).
NameLookup = Callable[[str, float], Optional[Tuple[List[str], Optional[str]]]]

#: The most one connection may carry before it is cut: well above any certificate chain,
#: policy or CRL this tool reads (each reader has a tighter cap of its own).
MAX_CONNECTION_BYTES = 32 * 1024 * 1024
#: The most one run of a probe may receive over all its connections: the work a server can
#: make the tool do (the cryptography is pure Python) is bounded by what it sends, so it is
#: bounded here, not left to the waiting allowances, which a server that never makes the tool
#: wait does not spend (R6-06 of mail-BC). Past it, the probe is cut and its phase is not
#: measured -- never read as an answer.
MAX_PROBE_BYTES = 48 * 1024 * 1024
#: The most one datagram is read into (the largest a UDP DNS answer can be).
MAX_DATAGRAM_BYTES = 65535

#: Pauses before a probe that failed on the network is run again, once the service has
#: answered before: long enough for a per-second limiter (Stalwart, 5 a second) to let the
#: next one in. Before the service has answered, only the first.
RETRY_PAUSES = (0.5, 1.5, 3.0)
#: The pace new connections are slowed to after a refused one (seconds between them), and
#: the slowest it gets.
_FIRST_PACE = 0.25
_SLOWEST_PACE = 1.0
#: After this many probes in a row that could not be run even with their retries, the rest
#: are not retried (the server has stopped answering): they are still recorded, but at once.
_MAX_STRIKES = 3

_sleep = time.sleep
_clock = time.monotonic

#: The kinds of failure the layer notes (see :func:`note_failure`).
NETWORK = "network"
CLOSED = "closed"
#: A reset before the server said a byte: a cut, except in the probes that declare that a
#: server may refuse their hello that way (:func:`resets_may_refuse`).
RESET = "reset"
#: Not a failure of the network (R7-03): a handshake this tool's client does not complete
#: (UNSUPPORTED), an answer past the size it may have (TOO_LONG). Recorded at once, never run
#: again (a retry or a longer --timeout gives the same), and said with its own cause.
UNSUPPORTED = "unsupported"
TOO_LONG = "too-long"
#: The server asks for a client certificate, which the tool does not have (R9-03).
CLIENT_CERTIFICATE = "client-certificate"
NOT_NETWORK = (UNSUPPORTED, TOO_LONG, CLIENT_CERTIFICATE)


def connection_seconds(timeout: float) -> float:
    """How long one connection may wait for the server in all: dialogue, handshake and
    reading included."""
    return max(30.0, 4 * timeout)


def service_seconds(timeout: float) -> float:
    """How long the probes of one service may wait for it in all (a few hundred
    connections)."""
    return max(600.0, 100 * timeout)


def domain_seconds(timeout: float) -> float:
    """How long a target's MX lookup, its SRV discovery, and separately its domain checks,
    may wait for the network."""
    return max(300.0, 50 * timeout)


#: How often a read that may be cancelled looks at its cancellation while it waits.
CANCEL_SLICE = 0.25


class TimeLimitError(socket.timeout):
    """An allowance was spent (the connection's, the service's or the domain checks') or the
    scan was cancelled. A ``socket.timeout``, so every reader already treats it as one."""


@dataclass
class _Attempt:
    """What went wrong during one run of a probe (see :func:`measure`)."""

    failures: int = 0
    closed_only: bool = True
    resets_refuse: bool = False
    received: int = 0  # what its connections received, against MAX_PROBE_BYTES


class Budget:
    """One waiting allowance, and what could not be measured under it."""

    def __init__(self, seconds: float, cancel: Optional[threading.Event]) -> None:
        self.allowance = seconds
        self.waited = 0.0
        self.cancel = cancel
        self.phase: Tuple[str, ...] = ()
        self.unmeasured: List[str] = []
        #: The cause of each unmeasured phase that is not the network (see NOT_NETWORK).
        self.causes: Dict[str, str] = {}
        self.answered = False
        self.pace = 0.0
        self.last_open = 0.0
        self.strikes = 0
        self.control: Optional[Callable[[], bool]] = None
        self.attempts: List[_Attempt] = []
        self.cuts = 0
        """How many times something was recorded as not measured: a probe that returns while
        this rose lost its measure, whatever it says (see :func:`lost_since`)."""

    def left(self) -> float:
        """The seconds of waiting this budget has left."""
        return self.allowance - self.waited

    def expired(self) -> Optional[str]:
        """Why nothing more may be done under this budget, or None."""
        if self.cancel is not None and self.cancel.is_set():
            return "the scan was cancelled"
        if self.waited >= self.allowance:
            return "the time limit of this check was reached"
        return None

    def note(self, cause: str = NETWORK) -> None:
        """Record the current phase as not measured, for ``cause``; a phase also lost to the
        network is the network's (a retry might measure it)."""
        self.cuts += 1
        for name in self.phase:
            if name not in self.unmeasured:
                self.unmeasured.append(name)
                if cause in NOT_NETWORK:
                    self.causes[name] = cause
            elif cause not in NOT_NETWORK:
                self.causes.pop(name, None)


_LOCAL = threading.local()
_NAME_LOOKUP: List[NameLookup] = []


def _stack() -> List[Budget]:
    stack: Optional[List[Budget]] = getattr(_LOCAL, "stack", None)
    if stack is None:
        stack = _LOCAL.stack = []
    return stack


def set_cancel(event: Optional[threading.Event]) -> None:
    """Set (or clear) the calling thread's cancellation: every budget opened on it from now on
    stops as soon as ``event`` is set."""
    _LOCAL.cancel = event


def cancellation() -> Optional[threading.Event]:
    """The calling thread's cancellation, if any (see :func:`set_cancel`)."""
    event: Optional[threading.Event] = getattr(_LOCAL, "cancel", None)
    return event


def set_name_lookup(lookup: NameLookup) -> None:
    """Register how a name is resolved with the configured DNS servers (:mod:`dns` does, on
    import: the layer cannot import the DNS client, which is built on it)."""
    _NAME_LOOKUP[:] = [lookup]


def current() -> Optional[Budget]:
    """The innermost budget of the calling thread, or None outside any :func:`limit`."""
    stack = _stack()
    return stack[-1] if stack else None


@contextmanager
def limit(seconds: float) -> Iterator[Budget]:
    """Run the block under an allowance of ``seconds`` of waiting (see the module)."""
    budget = Budget(seconds, cancellation())
    stack = _stack()
    stack.append(budget)
    try:
        yield budget
    finally:
        stack.pop()


@contextmanager
def phase(*names: str) -> Iterator[None]:
    """Name what the block measures, for :func:`note_failure` (no-op outside a budget)."""
    budget = current()
    if budget is None:
        yield
        return
    previous, budget.phase = budget.phase, names
    try:
        yield
    finally:
        budget.phase = previous


def _charge(seconds: float) -> None:
    """Count ``seconds`` spent waiting for the network against every budget of the thread."""
    for budget in _stack():
        budget.waited += max(0.0, seconds)


def _stopped() -> Optional[str]:
    """Why no budget of the thread (nor its cancellation) allows another wait, or None."""
    for budget in _stack():
        why = budget.expired()
        if why is not None:
            return why
    event = cancellation()
    if event is not None and event.is_set():
        return "the scan was cancelled"
    return None


def _left() -> Optional[float]:
    """The waiting left in the thread's tightest budget, or None outside any."""
    stack = _stack()
    return min(budget.left() for budget in stack) if stack else None


def _refuse_when_stopped() -> None:
    """Raise :class:`TimeLimitError` (the phase recorded as not measured) once the thread may
    not wait any more."""
    why = _stopped()
    if why is not None:
        budget = current()
        if budget is not None:
            budget.note()
        raise TimeLimitError(why)


def note_failure(kind: str = NETWORK) -> None:
    """Record that something of the current phase could not be measured: inside a probe
    (:func:`measure`) a failure of the network that makes it run again, outside one the phase
    written down at once. ``kind`` is :data:`CLOSED` for a connection closed before the server
    said a byte (which the control question may still show to be an answer), or one of
    :data:`NOT_NETWORK`: written down at once with that cause, never run again."""
    budget = current()
    if budget is None:
        return
    if kind in NOT_NETWORK:
        budget.note(kind)  # not the network: run again, it would give the same
        return
    if budget.attempts:
        attempt = budget.attempts[-1]
        attempt.failures += 1
        refusal = kind == CLOSED or (kind == RESET and attempt.resets_refuse)
        attempt.closed_only = attempt.closed_only and refusal
    else:
        budget.note()


def mark() -> int:
    """A mark to pass to :func:`lost_since` (0 outside any budget)."""
    budget = current()
    return budget.cuts if budget is not None else 0


def lost_since(before: int) -> bool:
    """Whether something was recorded as not measured since :func:`mark` gave ``before``: the
    probe run in between lost its measure (a cut, the time limit, a cancellation), so what it
    returned is not the server's answer and must not be reported as confirmed."""
    budget = current()
    return budget is not None and budget.cuts > before


def resets_may_refuse() -> None:
    """Declare that the probe being measured is one a server may refuse by resetting the
    connection before a byte: a hello for a protocol version it has disabled, or for none of
    its cipher suites (OpenSSL 1.0.2 resets an SSL 2.0 hello it does not speak; Schannel
    resets a version it has disabled). For this probe alone, such a reset is settled like an
    orderly close -- after a retry, by the control question -- instead of being a cut. Every
    other probe (curves, signatures, the DHE prime, the certificate, the features) is refused
    with an alert by every stack, so a reset there stays a failure of the network."""
    budget = current()
    if budget is not None and budget.attempts:
        budget.attempts[-1].resets_refuse = True


def _layer_failure(kind: str) -> None:
    """A failure the layer saw: it only counts inside a probe being measured (a dialogue or
    a lookup outside one reports its own errors, as it always did), and not while the probe
    reads an answer that may come as silence, a close or a reset (:func:`answers_in_silence`)."""
    budget = current()
    if budget is not None and budget.attempts and not getattr(_LOCAL, "silence", 0):
        note_failure(kind)


def note_lost(kind: str = NETWORK) -> None:
    """A reader of the probe being measured lost the server's reply: a read that timed out, a
    handshake cut before its end (``kind`` :data:`CLOSED` when it ended before the first byte).
    Unless the probe reads silence as an answer (:func:`answers_in_silence`), a failure of the
    network. The layer leaves timeouts and ends of stream to the readers, which know whether
    the reply was complete."""
    _layer_failure(kind)


@contextmanager
def answers_in_silence() -> Iterator[None]:
    """The block reads a reply in which silence, a close or a reset IS the server's answer
    (an active probe after its trigger, a renegotiation request, a ROBOT padding vector):
    nothing it runs into on an open connection is noted as a failure of the network."""
    _LOCAL.silence = getattr(_LOCAL, "silence", 0) + 1
    try:
        yield
    finally:
        _LOCAL.silence -= 1


def mark_answered() -> None:
    """The service answered: from now on a failed probe is a failure to retry and record,
    not a sign that nothing is there."""
    budget = current()
    if budget is not None:
        budget.answered = True


def set_control(control: Callable[[], bool]) -> None:
    """Give the current budget its control question, unless it has one: a callable that asks
    the server something it answered before and says whether it still answers."""
    budget = current()
    if budget is not None and budget.control is None:
        budget.control = control


def clamp(timeout: float) -> float:
    """``timeout``, shortened to what is left of the thread's budgets; ``TimeLimitError`` (and
    the phase recorded as not measured) when nothing is."""
    _refuse_when_stopped()
    left = _left()
    return timeout if left is None else max(0.001, min(timeout, left))


def _pause(seconds: float) -> None:
    """Wait ``seconds`` between two attempts (not a wait for the server), or less when the
    scan is cancelled meanwhile."""
    event = cancellation()
    if event is None:
        _sleep(seconds)
    else:
        event.wait(seconds)


class _Waiting:
    """A context that charges the time it lasts to the thread's budgets (and to ``into``)."""

    def __init__(self, into: Optional[BoundedSocket] = None) -> None:
        self._into = into
        self._start = 0.0

    def __enter__(self) -> None:
        self._start = _clock()

    def __exit__(self, *_exc: object) -> None:
        spent = _clock() - self._start
        _charge(spent)
        if self._into is not None:
            self._into.waited += spent


def _count_probe_bytes(count: int) -> None:
    """Add ``count`` received bytes to the running probe; past :data:`MAX_PROBE_BYTES` the probe
    is cut: its phase is recorded as not measured (it is not run again -- that would only
    repeat the work) and the read ends with an error."""
    budget = current()
    if budget is None or not budget.attempts:
        return
    attempt = budget.attempts[-1]
    attempt.received += count
    if attempt.received > MAX_PROBE_BYTES:
        budget.note()
        raise OSError("the server sent more than this tool reads in one probe")


class BoundedSocket:
    """A socket whose every read and write ends within its connection's allowance and the
    thread's budgets, that is cancelled with the scan, and that carries at most
    :data:`MAX_CONNECTION_BYTES`. Anything else is passed to the socket it wraps."""

    def __init__(self, sock: socket.socket, timeout: float) -> None:
        self._sock = sock
        self._timeout: Optional[float] = timeout
        self._allowance = connection_seconds(timeout)
        self.waited = 0.0
        self._received = 0
        self._quiet = True  # nothing received since the last thing sent (or the dial)
        self._cut = False  # the wait being armed is shorter than the reader asked for

    def settimeout(self, timeout: Optional[float]) -> None:
        self._timeout = timeout

    def gettimeout(self) -> Optional[float]:
        return self._timeout

    def _arm(self) -> None:
        _refuse_when_stopped()
        left = self._allowance - self.waited
        budget_left = _left()
        if budget_left is not None:
            left = min(left, budget_left)
        if left <= 0:
            # A cut, never an answer: a probe that reads "no reply" as "not vulnerable" or
            # "not supported" must not be handed this as silence without it being recorded.
            budget = current()
            if budget is not None:
                budget.note()
            raise TimeLimitError("the time limit of this connection was reached")
        self._cut = self._timeout is None or left < self._timeout
        self._sock.settimeout(left if self._timeout is None else min(self._timeout, left))

    def _failed(self, exc: OSError) -> None:
        if isinstance(exc, socket.timeout):
            if self._cut and not isinstance(exc, TimeLimitError):
                # The wait ended because the connection's or the scan's allowance did, not
                # after the reader's own timeout: the tool stopped listening, the server was
                # not seen to be silent. A cut, noted, and raised as one (R3-B-02).
                budget = current()
                if budget is not None:
                    budget.note()
                raise TimeLimitError("the time limit of this connection was reached") from exc
            return  # silence is the reader's to judge (some probes wait for it on purpose)
        reset = isinstance(exc, (ConnectionResetError, BrokenPipeError))
        _layer_failure(RESET if reset and self._quiet else NETWORK)

    def _wait_for(self, size: int) -> bytes:
        """``recv`` within the armed wait, in slices of :data:`CANCEL_SLICE` seconds when the
        scan can be cancelled: a worker waiting for a server that never answers stops at the
        next slice once Ctrl+C (or the web's or MCP's cancel) sets the event, instead of
        holding the whole run until its timeout (R23-mail-11)."""
        event = cancellation()
        armed = self._sock.gettimeout()  # always set by _arm: None only to a type checker
        if event is None or armed is None:
            return self._sock.recv(size)
        end = _clock() + armed
        try:
            while True:
                self._sock.settimeout(max(0.001, min(CANCEL_SLICE, end - _clock())))
                try:
                    return self._sock.recv(size)
                except socket.timeout:
                    if event.is_set():
                        raise TimeLimitError("the scan was cancelled") from None
                    if _clock() >= end:
                        raise
        finally:
            self._sock.settimeout(armed)

    def recv(self, size: int) -> bytes:
        self._arm()
        try:
            with _Waiting(self):
                data = self._wait_for(size)
        except OSError as exc:
            self._failed(exc)
            raise
        if not data and self._quiet:
            _layer_failure(CLOSED)  # closed before a word in answer: maybe a refusal
        self._quiet = self._quiet and not data
        self._received += len(data)
        if self._received > MAX_CONNECTION_BYTES:
            _layer_failure(NETWORK)
            raise OSError("the server sent more than this tool reads on one connection")
        _count_probe_bytes(len(data))
        return data

    def send(self, data: bytes) -> int:
        self._arm()
        try:
            with _Waiting(self):
                sent = self._sock.send(data)
        except OSError as exc:
            self._failed(exc)
            raise
        self._quiet = True
        return sent

    def sendall(self, data: bytes) -> None:
        self._arm()
        try:
            with _Waiting(self):
                self._sock.sendall(data)
        except OSError as exc:
            self._failed(exc)
            raise
        self._quiet = True

    def close(self) -> None:
        self._sock.close()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._sock, name)


def _bounded(sock: socket.socket, timeout: float) -> socket.socket:
    if isinstance(sock, BoundedSocket):
        return sock  # type: ignore[unreachable]  # a connector that already bounded it
    return cast(socket.socket, BoundedSocket(sock, timeout))


def _is_address(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _system_lookup(host: str, port: int, wait: float) -> List[str]:
    """The addresses the system resolver gives ``host``, waited for at most ``wait`` seconds
    (and no longer than the scan is not cancelled): ``getaddrinfo`` has no timeout of its own,
    so it runs on a thread of its own and is not waited for past that."""
    outcome: List[Any] = []
    done = threading.Event()

    def run() -> None:
        try:
            outcome.append(socket.getaddrinfo(host, port, type=socket.SOCK_STREAM))
        except (OSError, ValueError) as exc:
            outcome.append(exc)
        finally:
            done.set()

    threading.Thread(target=run, name="resolve", daemon=True).start()
    end = _clock() + wait
    event = cancellation()
    with _Waiting():
        while not done.wait(min(0.1, max(0.0, end - _clock()))):
            if _clock() >= end:
                raise socket.gaierror(f"the name '{host}' did not resolve in time")
            if event is not None and event.is_set():
                raise TimeLimitError("the scan was cancelled")
    answer = outcome[0]
    if isinstance(answer, ValueError):  # UnicodeError: a label the IDNA codec cannot encode
        raise socket.gaierror(f"invalid host name: {answer}")
    if isinstance(answer, OSError):
        raise answer
    addresses: List[str] = []
    for info in answer:
        address = str(info[4][0])
        if address not in addresses:
            addresses.append(address)
    return addresses


def resolve(host: str, port: int, timeout: float) -> List[str]:
    """The addresses to connect to for ``host`` (itself for an address): with the configured
    DNS servers when there are some, else the system resolver, within ``timeout`` and the
    thread's budgets. ``socket.gaierror`` when it does not resolve."""
    if _is_address(host):
        return [host]
    wait = clamp(timeout)
    lookup = _NAME_LOOKUP[0](host, wait) if _NAME_LOOKUP else None
    if lookup is None:
        return _system_lookup(host, port, wait)
    addresses, error = lookup
    if not addresses:
        raise socket.gaierror(error or f"the name '{host}' has no address")
    return addresses


def _check_filter(host: str, addresses: List[str]) -> None:
    refuse = egress.current_filter()
    if refuse is not None and any(refuse(address) for address in addresses):
        raise egress.BlockedAddressError(
            f"refused by this deployment: '{host}' resolves to a private or reserved address")


def connect(address: Tuple[str, int], timeout: float) -> socket.socket:
    """A TCP connection to ``address`` through the layer: the name resolved (see
    :func:`resolve`), every address checked against the deployment's filter, the checked
    address dialled within the budgets, and the socket bounded. A name the IDNA codec
    refuses is a ``socket.gaierror``, like a name that does not resolve."""
    host, port = address[0], address[1]
    try:
        addresses = resolve(host, port, timeout)
    except socket.gaierror:
        _layer_failure(NETWORK)
        raise
    _check_filter(host, addresses)
    error: Optional[OSError] = None
    for ip in addresses:
        dial = clamp(timeout)
        try:
            with _Waiting():
                sock = socket.create_connection((ip, port), dial)
        except OSError as exc:
            if isinstance(exc, TimeLimitError):
                raise
            error = exc
            continue
        return _bounded(sock, timeout)
    assert error is not None  # resolve() never answers with an empty list
    _layer_failure(NETWORK)
    raise error


def stream(server: str, port: int, timeout: float, filtered: bool = True) -> socket.socket:
    """A TCP connection to a DNS server's address (DNS over TCP), bounded like
    :func:`connect`; ``filtered`` False for a resolver the deployment configured itself (the
    system's or ``--dns-server``, already checked by the web front end)."""
    if not filtered:
        _require_address(server)
        dial = clamp(timeout)
        with _Waiting():
            sock = socket.create_connection((server, port), dial)
        return _bounded(sock, timeout)
    return connect((server, port), timeout)


def _require_address(server: str) -> None:
    """Refuse a DNS server given as a name: ``connect`` would resolve it with the system's
    ``getaddrinfo``, outside this layer -- no time limit, no charge to the budget, no
    cancellation (R3-07). The CLI, the MCP and the web already only take addresses."""
    if not _is_address(server):
        raise OSError(f"a DNS server must be an IP address, not a name: {server!r}")


class BoundedDatagram:
    """A connected UDP socket under the same limits as :class:`BoundedSocket`: it refuses to
    wait once the thread's budgets are spent or the scan was cancelled, never waits longer than
    what is left, charges each wait, and reads at most :data:`MAX_DATAGRAM_BYTES`."""

    def __init__(self, sock: socket.socket) -> None:
        self._sock = sock
        self._timeout: Optional[float] = None

    def settimeout(self, value: Optional[float]) -> None:
        self._timeout = value

    def send(self, data: bytes) -> int:
        _refuse_when_stopped()
        return self._sock.send(data)

    def recv(self, size: int) -> bytes:
        _refuse_when_stopped()
        left = _left()
        wait = self._timeout
        if left is not None:
            wait = left if wait is None else min(wait, left)
        self._sock.settimeout(wait)
        with _Waiting():
            return self._sock.recv(min(size, MAX_DATAGRAM_BYTES))

    def close(self) -> None:
        self._sock.close()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._sock, name)


def datagram(server: str, port: int, filtered: bool = True) -> socket.socket:
    """A UDP socket connected to ``server`` (an address), bounded (see
    :class:`BoundedDatagram`): datagrams from any other address never arrive. ``filtered``
    False for a resolver the deployment configured itself; any other address (one a
    delegation of the scanned domain named) is held to the deployment's filter."""
    _refuse_when_stopped()
    _require_address(server)
    if filtered:
        _check_filter(server, [server])
    family = socket.AF_INET6 if ":" in server else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_DGRAM)
    try:
        sock.connect((server, port))
    except OSError:
        sock.close()
        raise
    return cast(socket.socket, BoundedDatagram(sock))


def measure(call: Callable[[], T]) -> T:
    """Run one probe under the current budget, again while it fails on the network (see the
    module); what still fails is recorded as not measured. Outside a budget, once."""
    budget = current()
    if budget is None:
        return call()
    pauses: List[float] = []
    if budget.strikes < _MAX_STRIKES:
        pauses = list(RETRY_PAUSES) if budget.answered else list(RETRY_PAUSES[:1])
    while True:
        attempt = _Attempt()
        budget.attempts.append(attempt)
        try:
            value = call()
        finally:
            budget.attempts.pop()
        if not attempt.failures:
            budget.strikes = 0
            return value
        if _stopped() is not None:
            budget.note()
            return value
        if attempt.closed_only:
            pauses = pauses[:1]  # a close is retried once, then the control question decides
        if pauses:
            _pause(pauses.pop(0))
            continue
        if attempt.closed_only and budget.control is not None and _ask(budget, budget.control):
            budget.strikes = 0
            return value  # it still answers: the close was its answer to this probe
        budget.strikes += 1
        budget.note()
        return value


def _ask(budget: Budget, control: Callable[[], bool]) -> bool:
    """The control question, run without counting its own failures."""
    budget.attempts.append(_Attempt())
    try:
        return control()
    except OSError:
        return False
    finally:
        budget.attempts.pop()


def probe(function: F) -> F:
    """Mark ``function`` as a probe: every call runs through :func:`measure`. Any function
    that opens a probe connection (:func:`open_connection`) must be one."""
    @functools.wraps(function)
    def measured(*args: Any, **kwargs: Any) -> Any:
        return measure(lambda: function(*args, **kwargs))

    return cast(F, measured)


def open_connection(opener: Opener, address: Tuple[str, int], timeout: float) -> socket.socket:
    """Open a probe's connection with ``opener`` (a direct :func:`connect`, or a STARTTLS
    connector built on it), paced once the service has refused one, and bounded. A failure
    is noted for :func:`measure`, which decides whether to run the probe again."""
    budget = current()
    if budget is None:
        try:
            return _bounded(opener(address, timeout), timeout)
        except ValueError as exc:
            raise socket.gaierror(f"invalid host name: {exc}") from exc
    if not budget.attempts:
        raise RuntimeError("a probe connection outside budget.measure (see budget.probe)")
    wait = clamp(timeout)
    if budget.pace:
        _pause(max(0.0, min(budget.last_open + budget.pace - _clock(), wait)))
    budget.last_open = _clock()
    try:
        sock = opener(address, clamp(timeout))
    except (OSError, ValueError) as exc:
        if isinstance(exc, (TimeLimitError, egress.BlockedAddressError)):
            raise
        note_failure(NETWORK)
        if budget.answered:
            budget.pace = min(_SLOWEST_PACE, max(_FIRST_PACE, budget.pace * 2))
        if isinstance(exc, ValueError):
            raise socket.gaierror(f"invalid host name: {exc}") from exc
        raise
    return _bounded(sock, timeout)
