"""Tests for deterministic dual workload generator (seed=42)."""

from __future__ import annotations

import hashlib
import time
from decimal import Decimal
from pathlib import Path

import duckdb

from scp_verifier.replay.workload import generate_dual_workload
from scp_verifier.shield import ClientPathShield

EXPECTED_CATEGORIES = {
    "FLOAT_IEEE754_DRIFT",
    "TIMEZONE_BOUNDARY_SHIFT",
    "MISSING_JOIN_CARDINALITY_FANOUT",
    "NULL_VS_EMPTY_SEMANTIC_DRIFT",
    "STATUS_ENUM_MAPPING_GAP",
    "LATENCY_P95_REGRESSION",
}


def _table_digest(db_path: Path) -> str:
    conn = duckdb.connect(str(db_path), read_only=True)
    try:
        rows = conn.execute(
            """
            SELECT entry_id, account_id, CAST(amount_brl AS VARCHAR),
                   event_ts_utc, business_date, status_code, COALESCE(notes, '<NULL>')
            FROM ledger_entries
            ORDER BY entry_id, amount_brl, business_date, status_code
            """
        ).fetchall()
    finally:
        conn.close()
    h = hashlib.sha256()
    for row in rows:
        h.update("|".join(str(col) for col in row).encode("utf-8"))
    return h.hexdigest()


def test_workload_determinism_and_planted_defects(tmp_path: Path) -> None:
    shield = ClientPathShield(allowed_roots=(tmp_path,))
    run_a = generate_dual_workload(
        seed=42, num_rows=500, num_api_requests=80, output_dir=tmp_path / "run_a", shield=shield
    )
    run_b = generate_dual_workload(
        seed=42, num_rows=500, num_api_requests=80, output_dir=tmp_path / "run_b", shield=shield
    )

    assert set(run_a.planted_defects.keys()) == EXPECTED_CATEGORIES
    for category, ids in run_a.planted_defects.items():
        assert len(ids) >= 3, f"Expected >= 3 planted cases for {category}"

    assert run_a.api_workload_path.read_bytes() == run_b.api_workload_path.read_bytes()
    assert run_a.planted_defects_path.read_bytes() == run_b.planted_defects_path.read_bytes()
    assert _table_digest(run_a.legacy_db_path) == _table_digest(run_b.legacy_db_path)
    assert _table_digest(run_a.candidate_clean_db_path) == _table_digest(run_a.legacy_db_path)
    assert _table_digest(run_a.candidate_buggy_db_path) != _table_digest(run_a.legacy_db_path)


def test_full_100k_workload_materialization_and_decimal_schema(tmp_path: Path) -> None:
    shield = ClientPathShield(allowed_roots=(tmp_path,))
    started = time.perf_counter()
    manifest = generate_dual_workload(
        seed=42, num_rows=100_000, num_api_requests=100, output_dir=tmp_path / "full", shield=shield
    )
    elapsed = time.perf_counter() - started
    assert elapsed < 10.0

    conn = duckdb.connect(str(manifest.legacy_db_path), read_only=True)
    try:
        count_row = conn.execute("SELECT COUNT(*) FROM ledger_entries").fetchone()
        assert count_row is not None and count_row[0] == 100_000
        col_types = {
            row[0]: row[1] for row in conn.execute("DESCRIBE ledger_entries").fetchall()
        }
        assert col_types["amount_brl"] == "DECIMAL(18,4)"
        sample = conn.execute("SELECT amount_brl FROM ledger_entries LIMIT 1").fetchone()
        assert sample is not None and isinstance(sample[0], Decimal)
    finally:
        conn.close()
