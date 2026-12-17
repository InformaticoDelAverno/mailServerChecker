"""An SMTP service whose STARTTLS an active attacker can strip to cleartext.

The reason the ``vulnerability`` kind exists, and a check no data rule can
express: it *correlates* a transport observation with a domain policy. Inbound
SMTP TLS is opportunistic -- a sending MTA tries STARTTLS and, if the ``220`` is
tampered with or the ``EHLO`` never advertises it, silently delivers in the
clear. Two mechanisms close that hole by *committing* the domain to authenticated
TLS: MTA-STS in ``enforce`` mode (RFC 8461) and DANE/TLSA (RFC 7672). When a
STARTTLS exchanger has neither, a man in the middle can strip the upgrade and
force cleartext delivery, and the recipient cannot tell.

So this fires only when: the service is the SMTP relay (port 25 -- MTA-STS and DANE
for SMTP govern MTA-to-MX delivery, RFC 8461 and RFC 7672; a mail client submitting on
587 consults neither), it upgrades with STARTTLS, it advertised STARTTLS -- and
*neither* an MTA-STS policy that a sender would actually enforce for this exchanger
(:func:`mail_server_checker.mtasts.protects`: valid record, authenticated HTTPS
certificate, ``enforce`` mode, this MX listed) *nor* a DNSSEC-validated DANE match
protects it.

And only when both absences are established. A TLSA lookup that got no answer, TLSA records
whose DNSSEC could not be validated, an ``_mta-sts`` lookup that got no answer, a published
policy whose HTTPS fetch got no answer, or a policy that would protect the exchanger but whose
certificate was not checked (``--no-trust``, no answer to the retrieval) say nothing about
whether delivery is pinned to TLS: the check then stays silent rather than assert "no
DANE" or "no MTA-STS" (R4-04), and what could not be looked up is reported where it belongs
(DANE-LOOKUP-FAILED, DANE-UNVERIFIED, DNS-LOOKUP-FAILED). A pinned ``host:port`` scan, which
reads no domain policy, has not established that no MTA-STS policy covers the exchanger: it
does not raise this either -- scan the domain to judge it.
"""

from __future__ import annotations

from typing import Any, Optional

from mail_server_checker import mtasts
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


#: The relay port: the one MTA-STS and DANE for SMTP protect.
_RELAY_PORT = 25


def _mtasts_enforces(service: ServerView) -> bool:
    policies = service.policies
    return policies is not None and mtasts.protects(policies.mtasts, service.host)


def _undetermined(service: ServerView) -> bool:
    """Whether DANE or MTA-STS could not be established for this exchanger (see the module).
    A pinned ``host:port`` scan reads no domain policy at all: whether an MTA-STS policy
    covers the exchanger was never asked, so its absence is not established either."""
    if service.policies is None:
        return True
    dane = service.dane
    if dane is not None and (dane.error is not None or (
            bool(dane.records) and dane.dnssec_validated is None)):
        return True
    # An _mta-sts lookup without an answer, a published policy whose fetch got none, or one
    # that would protect this exchanger but whose certificate was not checked (R5-02 of mail-BC).
    policy = service.policies.mtasts
    return policy is not None and mtasts.undetermined(policy, service.host)


def check(service: ServerView) -> Optional[Any]:
    if service.protocol != "smtp" or service.implicit_tls or service.port != _RELAY_PORT:
        return None  # STARTTLS stripping is the opportunistic MTA-to-MX (port 25) problem
    if not service.starttls_advertised:
        return None  # a service that never offered STARTTLS is a different finding
    if _dane_protects(service) or _mtasts_enforces(service):
        return None  # delivery is pinned to authenticated TLS; stripping fails
    if _undetermined(service):
        return None  # an absence that was not established is not asserted (R4-04)

    # Reached only when neither mechanism protects delivery: both are what is missing.
    return Detected(evidence=["no MTA-STS enforce", "no DANE/TLSA"])
