"""End-to-end integration and 4-interface parity tests (SDK == CLI == REST == MCP)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
from typer.testing import CliRunner

from scp_verifier import ShadowCutoverVerifier
from scp_verifier.api import create_app
from scp_verifier.cli import app as cli_app
from scp_verifier.cutover import verify_certificate_offline
from scp_verifier.mcp import handle_jsonrpc_request
from scp_verifier.replay import generate_dual_workload
from scp_verifier.shield import ClientPathShield


def _unwrap_mcp(resp: dict[str, Any]) -> dict[str, Any]:
    text = str(resp["result"]["content"][0]["text"])
    assert text.startswith("<untrusted_data>\n") and text.endswith("\n</untrusted_data>")
    inner = text.removeprefix("<untrusted_data>\n").removesuffix("\n</untrusted_data>")
    parsed: dict[str, Any] = json.loads(inner)
    return parsed


def _mcp_call(
    sdk: ShadowCutoverVerifier, name: str, args: dict[str, Any], req_id: int
) -> dict[str, Any]:
    return _unwrap_mcp(
        handle_jsonrpc_request(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "tools/call",
                "params": {"name": name, "arguments": args},
            },
            sdk,
        )
    )


def _cli_json(runner: CliRunner, args: list[str]) -> dict[str, Any]:
    res = runner.invoke(cli_app, args)
    assert res.exit_code == 0, res.output
    parsed: dict[str, Any] = json.loads(res.stdout)
    return parsed


def _strip_timing(data: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in data.items() if k != "elapsed_ms"}


def _normalize_eval(data: dict[str, Any]) -> dict[str, Any]:
    out = dict(data)
    out["cases"] = [
        {**c, "details": re.sub(r"transition_ms=[0-9.]+", "transition_ms=<ms>", str(c["details"]))}
        for c in data["cases"]
    ]
    return out


def test_e2e_cutover_lifecycle_and_four_interface_parity(tmp_path: Path) -> None:
    shield = ClientPathShield(state_dir=tmp_path / "state", allowed_roots=(tmp_path,))
    wl = generate_dual_workload(
        seed=42, num_rows=500, num_api_requests=40, output_dir=tmp_path / "wl", shield=shield
    )
    db_path = tmp_path / "state" / "cutover_state.db"
    sdk = ShadowCutoverVerifier(db_path=db_path, shield=shield)
    runner = CliRunner()
    api_client = TestClient(create_app(sdk))
    tmp_arg = ["--allowed-root", str(tmp_path)]

    # 1. Parity on diff_sql across SDK, CLI, REST, and MCP
    sdk_diff = _strip_timing(sdk.diff_sql(wl.legacy_db_path, wl.candidate_buggy_db_path))
    cli_diff = _strip_timing(
        _cli_json(
            runner,
            ["diff-sql", str(wl.legacy_db_path), str(wl.candidate_buggy_db_path), *tmp_arg],
        )
    )
    rest_diff = _strip_timing(
        api_client.post(
            "/api/v1/diff-sql",
            json={
                "legacy_db": str(wl.legacy_db_path),
                "candidate_db": str(wl.candidate_buggy_db_path),
            },
        ).json()
    )
    mcp_diff = _strip_timing(
        _mcp_call(
            sdk,
            "scp_diff_sql",
            {"legacy_db": str(wl.legacy_db_path), "candidate_db": str(wl.candidate_buggy_db_path)},
            1,
        )
    )
    assert sdk_diff == cli_diff == rest_diff == mcp_diff
    assert sdk_diff["parity_passed"] is False

    # 2. Parity on diagnose across SDK, CLI, REST, and MCP
    sdk_diag = sdk.diagnose(
        wl.legacy_db_path, wl.candidate_buggy_db_path, api_workload_jsonl=wl.api_workload_path
    )
    cli_diag = _cli_json(
        runner,
        [
            "diagnose",
            str(wl.legacy_db_path),
            str(wl.candidate_buggy_db_path),
            "--api-workload",
            str(wl.api_workload_path),
            *tmp_arg,
        ],
    )
    rest_diag = api_client.post(
        "/api/v1/diagnose",
        json={
            "legacy_db": str(wl.legacy_db_path),
            "candidate_db": str(wl.candidate_buggy_db_path),
            "api_workload_jsonl": str(wl.api_workload_path),
        },
    ).json()
    mcp_diag = _mcp_call(
        sdk,
        "scp_diagnose",
        {
            "legacy_db": str(wl.legacy_db_path),
            "candidate_db": str(wl.candidate_buggy_db_path),
            "api_workload_jsonl": str(wl.api_workload_path),
        },
        2,
    )
    assert sdk_diag == cli_diag == rest_diag == mcp_diag
    assert len(sdk_diag["counts_by_category"]) == 6

    # 3. Parity on replay_api across SDK, CLI, and REST
    sdk_rep = sdk.replay_api(wl.api_workload_path, candidate_variant="clean")
    cli_rep = _cli_json(runner, ["replay-api", str(wl.api_workload_path), *tmp_arg])
    rest_rep = api_client.post(
        "/api/v1/replay-api", json={"workload_jsonl": str(wl.api_workload_path)}
    ).json()
    for d in (sdk_rep, cli_rep, rest_rep):
        for k in ("legacy_p95_ms", "candidate_p95_ms", "p95_regression_ratio"):
            d.pop(k, None)
    assert sdk_rep == cli_rep == rest_rep
    assert sdk_rep["intercepted_mutations_count"] == 10

    # 4. E2E Cutover: Init -> Buggy Auto-Rollback (<50ms) -> Reset -> Clean 100% -> Certify
    mig_id = "e2e-mig-01"
    assert api_client.post("/api/v1/cutover/init", json={"migration_id": mig_id}).status_code == 200
    rb = api_client.post(
        "/api/v1/cutover/advance",
        json={
            "migration_id": mig_id,
            "critical_financial_mismatches": int(sdk_diag["critical_financial_mismatches"]),
            "contract_drift_count": int(sdk_diag["contract_drift_count"]),
            "p95_regression_ratio": "1.0200",
            "root_causes": sorted(sdk_diag["counts_by_category"].keys()),
        },
    ).json()
    assert rb["to_stage"] == "AUTO_ROLLBACK_TO_LEGACY"
    assert rb["transition_ms"] < 50.0

    _cli_json(runner, ["cutover", "reset", mig_id, "--db-path", str(db_path), *tmp_arg])
    assert sdk.diff_sql(wl.legacy_db_path, wl.candidate_clean_db_path)["parity_passed"] is True
    for _ in range(4):
        adv = sdk.cutover_advance(
            mig_id,
            critical_financial_mismatches=0,
            contract_drift_count=0,
            p95_regression_ratio="1.0100",
        )
    assert adv["to_stage"] == "CUTOVER_100_PCT"

    s_sdk = sdk.cutover_status(mig_id)
    s_cli = _cli_json(runner, ["cutover", "status", mig_id, "--db-path", str(db_path), *tmp_arg])
    s_rest = api_client.get(f"/api/v1/cutover/{mig_id}/status").json()
    s_mcp = _mcp_call(sdk, "scp_cutover_status", {"migration_id": mig_id}, 3)
    assert s_sdk == s_cli == s_rest == s_mcp

    cert_out = _cli_json(
        runner,
        [
            "certify",
            mig_id,
            "--rows",
            "500",
            "--api-requests",
            "40",
            "--output-dir",
            str(tmp_path / "certs"),
            "--db-path",
            str(db_path),
            *tmp_arg,
        ],
    )
    assert cert_out["certificate"]["status"] == "APPROVED_FOR_CUTOVER"
    assert verify_certificate_offline(cert_out["certificate"]) is True

    # 5. Parity on eval across SDK, CLI, REST, and MCP
    e_sdk = _normalize_eval(sdk.run_evals(seed=42, num_rows=400, work_dir=tmp_path / "eval_s"))
    e_cli = _normalize_eval(
        _cli_json(
            runner, ["eval", "--rows", "400", "--work-dir", str(tmp_path / "eval_c"), *tmp_arg]
        )
    )
    e_rest = _normalize_eval(
        api_client.post(
            "/api/v1/eval", json={"seed": 42, "num_rows": 400, "work_dir": str(tmp_path / "eval_r")}
        ).json()
    )
    e_mcp = _normalize_eval(
        _mcp_call(
            sdk,
            "scp_eval",
            {"seed": 42, "num_rows": 400, "work_dir": str(tmp_path / "eval_m")},
            4,
        )
    )
    assert e_sdk == e_cli == e_rest == e_mcp

    # 6. FastAPI & MCP protocol guards
    assert api_client.get("/api/v1/health").status_code == 200
    assert (
        api_client.post(
            "/api/v1/diff-sql", json={"legacy_db": "private.key", "candidate_db": "b"}
        ).status_code
        == 403
    )
    assert (
        api_client.post(
            "/api/v1/cutover/reset", json={"migration_id": "missing", "reason": "x"}
        ).status_code
        == 422
    )
    init_r = handle_jsonrpc_request({"jsonrpc": "2.0", "id": 5, "method": "initialize"}, sdk)
    assert init_r["result"]["serverInfo"]["name"] == "scp-mcp"
    list_r = handle_jsonrpc_request({"jsonrpc": "2.0", "id": 6, "method": "tools/list"}, sdk)
    assert len(list_r["result"]["tools"]) == 4
    assert (
        handle_jsonrpc_request(
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {"name": "unknown_tool", "arguments": {}},
            },
            sdk,
        )["error"]["code"]
        == -32601
    )
