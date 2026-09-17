"""The web front end of mailServerChecker: the same scan over HTTP.

See :mod:`mail_server_checker.web.server` for the server itself.
"""

from __future__ import annotations

from .server import create_server, main

__all__ = ["create_server", "main"]
