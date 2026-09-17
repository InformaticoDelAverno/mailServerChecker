"""mailServerChecker -- audit the security of mail servers.

The package is deliberately dependency-free so it can be dropped onto any host
that has a reasonably modern Python 3 interpreter. The TLS records and the
cryptography needed to enumerate what a mail server offers -- over STARTTLS or
implicit TLS on SMTP, IMAP and POP3 -- live in this package, not in OpenSSL, so
the same probe can reach a legacy server a system OpenSSL would refuse to speak
to. The DNS layer (MX, SPF, DKIM, DMARC, DANE/TLSA, MTA-STS, TLS-RPT) is spoken
by hand for the same reason.

Public entry points:
    mail_server_checker.cli.main         -- command line interface
"""

from __future__ import annotations

__all__ = ["PRODUCT_NAME", "USER_AGENT", "__version__"]

__version__ = "0.1.0"

PRODUCT_NAME = "mailServerChecker"

#: Identification string sent on the layers that carry one (the HTTP fetch of an
#: MTA-STS policy, the SMTP client identity). It is intentionally recognisable so
#: administrators can correlate a scan with their logs.
USER_AGENT = f"mailServerChecker/{__version__}"
