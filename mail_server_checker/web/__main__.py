"""Allow ``python -m mail_server_checker.web`` to start the web server."""

from __future__ import annotations

import sys

from .server import main

if __name__ == "__main__":
    sys.exit(main())
