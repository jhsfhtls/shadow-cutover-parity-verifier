"""Adversarial needle-in-a-haystack test: R$ 0.01 drift inside 100,000 rows."""

from __future__ import annotations

import shutil
from pathlib import Path

import duckdb

from scp_verifier.diff import RootCauseCategory, StreamingDiffEngine
from scp_verifier.replay import generate_dual_workload
from scp_verifier.shield import ClientPathShield


def test_detects_single_one_cent_drift_in_100k_rows(tmp_path: Path) -> None:
    shield = ClientPathShield(allowed_roots=(tmp_path,))
    manifest = generate_dual_workload(
        seed=42, num_rows=100_000, num_api_requests=20, output_dir=tmp_path / "wl", shield=shield
    )
    needle_db = tmp_path / "needle_cand.duckdb"
    shutil.copy2(manifest.candidate_clean_db_path, needle_db)

    conn = duckdb.connect(str(needle_db))
    try:
        conn.execute(
            "UPDATE ledger_entries "
            "SET amount_brl = amount_brl + CAST('0.0100' AS DECIMAL(18, 4)) "
            "WHERE entry_id = 'ENT-0077777'"
        )
    finally:
        conn.close()

    report = StreamingDiffEngine(shield=shield).diff_duckdb_tables(
        manifest.legacy_db_path, needle_db
    )
    assert report.elapsed_ms < 5000.0
    assert report.parity_passed is False
    assert len(report.discrepancies) == 1
    assert report.discrepancies[0].entity_key == "ENT-0077777"
    assert report.discrepancies[0].category == RootCauseCategory.FLOAT_IEEE754_DRIFT
    assert report.critical_financial_mismatches == 1
