"""A certificate valid for longer than the CA/Browser Forum permits.

This is a plugin rather than a policy rule because it has to *compute* something
the rule language cannot: the number of days between two dates. Since September
2020 a publicly-trusted certificate must be valid for no more than 398 days; a
much longer window is a sign of a private or misissued certificate and, if the
key is ever exposed, a much longer exposure. It applies to any TLS endpoint,
mail exchangers included.
"""

from __future__ import annotations

from typing import Any, Optional

from mail_server_checker.plugins import Detected, ServerView

ID = "CERT-EXCESSIVE-LIFETIME"
NAME = "Certificate valid for longer than 398 days"
SEVERITY = "low"
DESCRIPTION = "The certificate's validity window is longer than the CA/Browser Forum maximum."
REMEDIATION = "Reissue with a validity period of at most 398 days and automate renewal."
REFERENCES = ["CA/Browser Forum Baseline Requirements"]
KIND = "check"

_MAXIMUM_DAYS = 398


def check(service: ServerView) -> Optional[Any]:
    leaf = service.certificate()
    if leaf is None or leaf.not_before is None or leaf.not_after is None:
        return None
    seconds = leaf.not_after - leaf.not_before
    if seconds > _MAXIMUM_DAYS * 86400:
        # Compare seconds, not floored days: a 398-day-and-12-hour window exceeds the 398-day
        # maximum, yet floored days would read 398 and miss it. Report ceiling days so the
        # evidence never understates a window that is over the line.
        days = -(-seconds // 86400)
        return Detected(evidence=[f"valid for {days} days"])
    return None
