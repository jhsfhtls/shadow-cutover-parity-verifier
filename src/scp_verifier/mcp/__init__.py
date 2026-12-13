"""Read-only MCP server (`scp-mcp`) exports."""

from __future__ import annotations

from scp_verifier.mcp.server import handle_jsonrpc_request, main, wrap_untrusted_data

__all__ = ["handle_jsonrpc_request", "main", "wrap_untrusted_data"]
