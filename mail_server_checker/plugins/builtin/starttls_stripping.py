"""An SMTP service whose STARTTLS an active attacker can strip to cleartext.

The reason the ``vulnerability`` kind exists, and a check no data rule can
express: it *correlates* a transport observation with a domain policy. Inbound
SMTP TLS is opportunistic -- a sending MTA tries STARTTLS and, if the ``220`` is
tampered with or the ``EHLO`` never advertises it, silently delivers in the
clear. Two mechanisms close that hole by *committing* the domain to authenticated
TLS: MTA-STS in ``enforce`` mode (RFC 8461) and DANE/TLSA (RFC 7672). When a
STARTTLS exchanger has neither, a man in the middle can strip the upgrade and
force cleartext delivery, and the recipient cannot tell.

So this fires only when: the service is SMTP, it upgrades with STARTTLS (not
implicit TLS), it advertised STARTTLS -- and *neither* an enforcing MTA-STS
policy *nor* a DNSSEC-validated DANE match protects it.
"""

from __future__ import annotations

from typing import Any, Optional

from mail_server_checker.plugins import Detected, ServerView

ID = "STARTTLS-STRIPPABLE"
NAME = "STARTTLS can be stripped to cleartext (no MTA-STS enforce, no DANE)"
SEVERITY = "medium"
DESCRIPTION = (
    "This SMTP exchanger offers STARTTLS but the domain commits to it through neither "
    "MTA-STS 'enforce' nor a DNSSEC-validated DANE/TLSA record, so an active attacker on the "
    "mail path can strip the upgrade and force the message to be delivered in the clear."
)
REMEDIATION = (
    "Publish an MTA-STS policy in 'enforce' mode (RFC 8461) and/or a DNSSEC-signed DANE/TLSA "
    "record for the exchanger (RFC 7672), so a sending MTA refuses to fall back to cleartext."
)
REFERENCES = ["RFC 8461", "RFC 7672", "RFC 3207"]
KIND = "vulnerability"


def _dane_protects(service: ServerView) -> bool:
    dane = service.dane
    return dane is not None and dane.matches is True and dane.dnssec_validated is True


def _mtasts_enforces(service: ServerView) -> bool:
    policies = service.policies
    if policies is None or policies.mtasts is None:
        return False
    return policies.mtasts.mode == "enforce"


def check(service: ServerView) -> Optional[Any]:
    if service.protocol != "smtp" or service.implicit_tls:
        return None  # STARTTLS stripping is the opportunistic-SMTP (STARTTLS) problem
    if not service.starttls_advertised:
        return None  # a service that never offered STARTTLS is a different finding
    if _dane_protects(service) or _mtasts_enforces(service):
        return None  # delivery is pinned to authenticated TLS; stripping fails

    # Reached only when neither mechanism protects delivery: both are what is missing.
    return Detected(evidence=["no MTA-STS enforce", "no DANE/TLSA"])
