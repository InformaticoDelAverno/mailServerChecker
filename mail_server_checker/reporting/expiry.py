"""The expiry calendar: what runs out, where, and when.

A finding says a certificate has expired, or is about to, **once it already hurts**. The
question an administrator actually asks is the other one -- *what expires on me in the next
ninety days?* -- and no finding answers it, because a finding belongs to one service and the
answer belongs to the whole run.

So this is a section of the report, not of a service: one list for the entire audit, ordered
by the date itself, with anything already past its date at the head and marked as such. Each
entry says **what** expires (the certificate, by its subject), **where** it lives (the domain
and the service that presented it) and **when** it goes, with the days left.

What is in the calendar is what the tool measures and dates: the X.509 certificates of every
endpoint -- the leaf and every certificate the server chained behind it, because an
intermediate that lapses takes the service down exactly as a leaf does. Nothing else the tool
records carries a real expiry instant: an MTA-STS ``max_age`` is a cache lifetime, not a date,
and a DKIM key, an SPF record or a DMARC policy have no end date at all. Inventing one would
make the calendar say something nobody measured.

**Where the count starts from.** A reanalysis judges stored observations, and those
observations were taken on the day of the original scan -- which is exactly the date
:attr:`~..models.MailScanReport.scanned_at` keeps, reanalysis included. The calendar counts
from there and never from "today": a certificate the run watched with forty days left had
forty days left *then*, and a report re-rendered six months on must not silently move the
date. Only a report with no stamp at all (one built by hand, or written before the field
existed) falls back to the clock.
"""

from __future__ import annotations

import math
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import List, Optional

from ..i18n import Translator
from ..models import CertificateInfo, EndpointResult, MailScanReport

__all__ = [
    "DEFAULT_EXPIRY_WINDOW",
    "CalendarEntry",
    "entries",
    "line",
    "reference_time",
    "window_note",
]

#: How far ahead the calendar looks when nothing else is asked (``--expiry-window``).
DEFAULT_EXPIRY_WINDOW = 90

_SECONDS_PER_DAY = 86400.0


@dataclass(frozen=True)
class CalendarEntry:
    """One thing that expires, and where it was found."""

    kind: str
    """What sort of thing this is -- ``certificate`` for everything the tool dates today."""
    what: str
    """Its identity as the wire spells it: the certificate's subject. Empty when the
    certificate carries no subject, which the renderers say in words rather than leave blank."""
    domain: str
    """The target it was found under, as the run was asked for it."""
    service: str
    """The service that presented it, ``smtp mx1.example.com:25``."""
    host: str
    port: int
    protocol: str
    expires_at: int
    """The expiry instant, as Unix time -- what the list is ordered by."""
    date: str
    """That instant as a plain ``YYYY-MM-DD`` UTC date: data, the same in every language."""
    days: int
    """Days left, counted from the run's own reference instant: **negative** once the date
    has passed, and never zero -- a part of a day counts as a day, in both directions."""

    @property
    def expired(self) -> bool:
        """Whether the date has already gone by, as of the run's reference instant."""
        return self.days < 0


def reference_time(report: MailScanReport) -> float:
    """The instant the calendar counts from: when the observations in ``report`` were taken.

    That is :attr:`~..models.MailScanReport.scanned_at`, which a reanalysis keeps pointing at
    the **original** scan -- so re-judging a stored report six months later does not quietly
    grant every certificate six more months of life. A stamp with no timezone is read as UTC
    (the tool only ever writes UTC), and a report with no usable stamp -- built by hand, or
    written before the field existed -- falls back to the clock, which is the best this can do
    without guessing.
    """
    stamp = report.scanned_at
    if not stamp:
        return time.time()
    text = f"{stamp[:-1]}+00:00" if stamp.endswith("Z") else stamp
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        return time.time()
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.timestamp()


def _whole_days(seconds: float) -> int:
    """A span in seconds as whole days, rounded **up** and never below one.

    Rounding up is what a person means by "it goes tomorrow": eleven hours left is a day
    left, not zero. The floor of one keeps the sentence sayable at either edge -- there is no
    "0 days left" and no "expired 0 days ago" to write a plural for.
    """
    return max(1, math.ceil(seconds / _SECONDS_PER_DAY))


def _certificate_entry(
    certificate: CertificateInfo, domain: str, endpoint: EndpointResult,
    now: float, window: int,
) -> Optional[CalendarEntry]:
    """One certificate as a calendar entry, or ``None`` when it is undated or still far off.

    Already past its date is **always** in: the whole point of the section is that what has
    lapsed cannot be missed, whatever window was asked for.
    """
    if certificate.not_after is None:
        return None
    if certificate.not_after <= now:
        days = -_whole_days(now - certificate.not_after)
    else:
        days = _whole_days(certificate.not_after - now)
        if days > window:
            return None
    return CalendarEntry(
        kind="certificate",
        what=certificate.subject,
        domain=domain,
        service=f"{endpoint.protocol} {endpoint.host}:{endpoint.port}",
        host=endpoint.host,
        port=endpoint.port,
        protocol=endpoint.protocol,
        expires_at=certificate.not_after,
        date=time.strftime("%Y-%m-%d", time.gmtime(certificate.not_after)),
        days=days,
    )


def entries(report: MailScanReport, window: int) -> List[CalendarEntry]:
    """Everything in ``report`` that expires within ``window`` days, or already has.

    Ordered by the expiry instant itself, which is the order the section promises twice over:
    what has already lapsed sorts ahead of what has not, and inside each the nearest date
    comes first. Ties fall back to the domain, the service and the subject, so two runs over
    the same estate print the same list in the same order.
    """
    now = reference_time(report)
    found: List[CalendarEntry] = []
    for result in report.results:
        for endpoint in result.endpoints:
            if endpoint.certificate is None:
                continue
            for certificate in endpoint.certificate.certificates:
                entry = _certificate_entry(
                    certificate, result.target.raw, endpoint, now, window)
                if entry is not None:
                    found.append(entry)
    found.sort(key=lambda entry: (entry.expires_at, entry.domain, entry.service, entry.what))
    return found


def window_note(window: int, t: Translator, *, empty: bool) -> str:
    """The line under the heading: what the window covers, or that nothing falls in it.

    The empty case is not silence. A section that disappears when it has nothing to say
    leaves the reader unable to tell "nothing expires" from "nobody looked", and the second
    is the one that costs a Saturday.
    """
    base = "rep.cal.none" if empty else "rep.cal.window"
    return t(f"{base}_one" if window == 1 else base, days=window)


def line(entry: CalendarEntry, t: Translator) -> str:
    """One entry as the sentence every human format prints: what, where, when, days."""
    days = abs(entry.days)
    base = "rep.cal.expired" if entry.expired else "rep.cal.item"
    return t(
        f"{base}_one" if days == 1 else base,
        what=entry.what or t("rep.val.unnamed"),
        domain=entry.domain,
        service=entry.service,
        date=entry.date,
        days=days,
    )
