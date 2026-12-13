"""Unit tests for ShadowReplayEngine across SQL and offline HTTP REST targets."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx

from scp_verifier.replay import (
    HTTPTarget,
    ShadowReplayEngine,
    SQLTarget,
    compute_p95_ms,
    generate_dual_workload,
)
from scp_verifier.shield import ClientPathShield, MockMutationSink


def test_sql_replay_clean_parity_and_buggy_detection(tmp_path: Path) -> None:
    shield = ClientPathShield(allowed_roots=(tmp_path,))
    manifest = generate_dual_workload(
        seed=42, num_rows=200, num_api_requests=20, output_dir=tmp_path / "wl", shield=shield
    )

    legacy = SQLTarget(manifest.legacy_db_path, name="legacy", shield=shield)
    clean = SQLTarget(manifest.candidate_clean_db_path, name="candidate_clean", shield=shield)
    buggy = SQLTarget(manifest.candidate_buggy_db_path, name="candidate_buggy", shield=shield)

    engine = ShadowReplayEngine(trace_id="test-sql-trace")
    query = "SELECT * FROM ledger_entries ORDER BY entry_id"

    clean_res = engine.replay_sql(legacy, clean, query)
    assert clean_res.parity_match is True
    assert clean_res.mismatched_keys == ()
    assert len(clean_res.telemetry) == 2

    buggy_res = engine.replay_sql(legacy, buggy, query)
    assert buggy_res.parity_match is False
    expected_bad: set[str] = set()
    for cat, ids in manifest.planted_defects.items():
        if cat != "LATENCY_P95_REGRESSION":
            expected_bad.update(ids)
    assert expected_bad.issubset(set(buggy_res.mismatched_keys))


def test_http_replay_offline_dry_run_and_one_cent_drift() -> None:
    dispatched_calls: list[tuple[str, str]] = []

    def make_transport(role: str) -> httpx.MockTransport:
        def handler(request: httpx.Request) -> httpx.Response:
            dispatched_calls.append((role, f"{request.method} {request.url.path}"))
            key = request.url.path.rsplit("/", maxsplit=1)[-1]
            amount = "100.0100" if (role == "candidate" and key == "API-0002") else "100.0000"
            gen_at = (
                "2026-01-15T14:00:00Z" if role == "legacy" else "2026-01-15T14:00:02Z"
            )
            body: dict[str, Any] = {
                "request_id": f"{role}-{key}",
                "generated_at": gen_at,
                "amount_brl": amount,
                "status_code": 200,
            }
            return httpx.Response(200, content=json.dumps(body).encode("utf-8"))

        return httpx.MockTransport(handler)

    leg_sink = MockMutationSink()
    cand_sink = MockMutationSink()
    requests: list[dict[str, Any]] = [
        {"request_key": "API-0001", "method": "GET", "path": "/api/v1/ledger/API-0001"},
        {"request_key": "API-0002", "method": "GET", "path": "/api/v1/ledger/API-0002"},
        {
            "request_key": "API-0003",
            "method": "POST",
            "path": "/api/v1/charge",
            "headers": {"Authorization": "Bearer secret"},
            "body": {"amount_brl": "250.0000"},
        },
        {
            "request_key": "API-0004",
            "method": "PUT",
            "path": "/api/v1/invoice/API-0004",
            "body": {"status": "PAID"},
        },
    ]

    with (
        HTTPTarget(
            "https://legacy.invalid",
            name="legacy_api",
            dry_run=True,
            sink=leg_sink,
            transport=make_transport("legacy"),
        ) as leg_target,
        HTTPTarget(
            "https://candidate.invalid",
            name="cand_api",
            dry_run=True,
            sink=cand_sink,
            transport=make_transport("candidate"),
        ) as cand_target,
    ):
        summary = ShadowReplayEngine().replay_api_batch(leg_target, cand_target, requests)

    assert summary.total_requests == 4
    assert summary.matched_count == 3
    assert summary.mismatched_count == 1
    assert summary.intercepted_mutations_count == 2
    assert leg_sink.count == 2
    assert cand_sink.count == 2
    # Mutating POST/PUT must never reach httpx transport
    assert all(call[1].startswith("GET ") for call in dispatched_calls)
    assert len(dispatched_calls) == 4
    assert compute_p95_ms([10.0, 20.0, 30.0, 40.0, 100.0]) == 100.0
    assert compute_p95_ms([]) == 0.0
