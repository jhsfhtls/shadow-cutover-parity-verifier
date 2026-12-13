"""Adversarial isolation tests for SQLTarget and HTTPTarget."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest

from scp_verifier.replay import HTTPTarget, SQLTarget, generate_dual_workload
from scp_verifier.shield import ClientPathShield, MockMutationSink, ShadowMutationSafetyError


def test_sql_target_blocks_mutations_and_multi_statements(tmp_path: Path) -> None:
    shield = ClientPathShield(allowed_roots=(tmp_path,))
    manifest = generate_dual_workload(
        seed=42, num_rows=30, num_api_requests=10, output_dir=tmp_path / "wl", shield=shield
    )
    target = SQLTarget(manifest.legacy_db_path, name="legacy", shield=shield)

    for bad_sql in (
        "DELETE FROM ledger_entries",
        "UPDATE ledger_entries SET amount_brl = 0",
        "SELECT 1; DROP TABLE ledger_entries",
    ):
        with pytest.raises(ShadowMutationSafetyError):
            target.execute(bad_sql)


def test_http_target_blocks_non_dry_run_mutation_before_transport() -> None:
    transport_hits = 0

    def handler(_: httpx.Request) -> httpx.Response:
        nonlocal transport_hits
        transport_hits += 1
        return httpx.Response(200, json={"ok": True})

    sink = MockMutationSink()
    with HTTPTarget(
        "https://prod.invalid",
        name="unsafe_target",
        dry_run=False,
        sink=sink,
        transport=httpx.MockTransport(handler),
    ) as target:
        with pytest.raises(ShadowMutationSafetyError):
            target.send("POST", "/api/v1/charge", json_body={"amount_brl": "50.0000"})

    assert transport_hits == 0
    assert sink.count == 0
