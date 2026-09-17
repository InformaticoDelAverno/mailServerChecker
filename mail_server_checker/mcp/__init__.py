"""The MCP front end of mailServerChecker: the same scan, driven by an LLM.

See :mod:`mail_server_checker.mcp.server` for the JSON-RPC server itself.
"""

from __future__ import annotations

from .server import MCPServer, main

__all__ = ["MCPServer", "main"]
