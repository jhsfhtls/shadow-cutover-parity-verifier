"""Read-only stdio JSON-RPC 2.0 MCP server (`scp-mcp`) with OWASP LLM01 wrapping."""

from __future__ import annotations

import json
import sys
from collections.abc import Mapping
from typing import Any

from scp_verifier.sdk import ShadowCutoverVerifier
from scp_verifier.shield import PathShieldError

_TOOLS: tuple[dict[str, Any], ...] = (
    {
        "name": "scp_diff_sql",
        "description": "Read-only DuckDB hash-bucket parity diff.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "legacy_db": {"type": "string"},
                "candidate_db": {"type": "string"},
                "table_name": {"type": "string"},
                "key_column": {"type": "string"},
            },
            "required": ["legacy_db", "candidate_db"],
        },
    },
    {
        "name": "scp_diagnose",
        "description": "Read-only SQL + REST root-cause diagnosis.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "legacy_db": {"type": "string"},
                "candidate_db": {"type": "string"},
                "api_workload_jsonl": {"type": "string"},
                "candidate_variant": {"type": "string"},
            },
            "required": ["legacy_db", "candidate_db"],
        },
    },
    {
        "name": "scp_cutover_status",
        "description": "Read-only canary stage and SHA-256 hash-chain status.",
        "inputSchema": {
            "type": "object",
            "properties": {"migration_id": {"type": "string"}},
            "required": ["migration_id"],
        },
    },
    {
        "name": "scp_eval",
        "description": "Run deterministic offline ParityEvalSuite (USD 0.00).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "seed": {"type": "integer"},
                "num_rows": {"type": "integer"},
                "work_dir": {"type": "string"},
            },
        },
    },
)


def wrap_untrusted_data(payload: Mapping[str, Any]) -> str:
    """Wrap untrusted external diff samples/results per OWASP LLM01."""
    serialized = json.dumps(dict(payload), indent=2, sort_keys=True)
    return f"<untrusted_data>\n{serialized}\n</untrusted_data>"


def _error_response(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def handle_jsonrpc_request(
    request: Mapping[str, Any],
    verifier: ShadowCutoverVerifier,
) -> dict[str, Any]:
    """Process a single JSON-RPC 2.0 MCP request strictly in read-only mode."""
    req_id = request.get("id")
    method = request.get("method")
    params = request.get("params") or {}

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "serverInfo": {"name": "scp-mcp", "version": "0.1.0"},
                "capabilities": {"tools": {}},
            },
        }

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": list(_TOOLS)}}

    if method != "tools/call":
        return _error_response(req_id, -32601, f"Method not found: {method!r}")

    if not isinstance(params, Mapping):
        return _error_response(req_id, -32602, "params must be an object.")

    tool_name = params.get("name")
    args = params.get("arguments") or {}
    if not isinstance(args, Mapping):
        return _error_response(req_id, -32602, "arguments must be an object.")

    try:
        if tool_name == "scp_diff_sql":
            result = verifier.diff_sql(
                str(args["legacy_db"]),
                str(args["candidate_db"]),
                table_name=str(args.get("table_name", "ledger_entries")),
                key_column=str(args.get("key_column", "entry_id")),
            )
        elif tool_name == "scp_diagnose":
            api_wl = args.get("api_workload_jsonl")
            result = verifier.diagnose(
                str(args["legacy_db"]),
                str(args["candidate_db"]),
                api_workload_jsonl=str(api_wl) if api_wl is not None else None,
                candidate_variant=str(args.get("candidate_variant", "buggy")),
            )
        elif tool_name == "scp_cutover_status":
            result = verifier.cutover_status(str(args["migration_id"]))
        elif tool_name == "scp_eval":
            work_dir = args.get("work_dir")
            result = verifier.run_evals(
                seed=int(args.get("seed", 42)),
                num_rows=int(args.get("num_rows", 1_000)),
                work_dir=str(work_dir) if work_dir is not None else None,
            )
        else:
            return _error_response(req_id, -32601, f"Unknown or non-read-only tool: {tool_name!r}")
    except (KeyError, ValueError, TypeError, PathShieldError) as exc:
        return _error_response(req_id, -32602, str(exc))

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "result": {"content": [{"type": "text", "text": wrap_untrusted_data(result)}]},
    }


def main() -> int:
    """Run read-only stdio JSON-RPC loop."""
    verifier = ShadowCutoverVerifier()
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
            if not isinstance(req, Mapping):
                resp = _error_response(None, -32600, "Invalid Request")
            else:
                resp = handle_jsonrpc_request(req, verifier)
        except json.JSONDecodeError as exc:
            resp = _error_response(None, -32700, f"Parse error: {exc}")
        sys.stdout.write(json.dumps(resp, separators=(",", ":")) + "\n")
        sys.stdout.flush()
    return 0
