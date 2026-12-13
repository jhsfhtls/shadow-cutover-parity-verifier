"""Unit tests for StreamingDiffEngine across 100k rows and all 6 root causes."""

from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path
from typing import Any

from scp_verifier.diff import DiffRootCauseClassifier, StreamingDiffEngine
from scp_verifier.replay import generate_dual_workload
from scp_verifier.shield import ClientPathShield


def test_streaming_diff_100k_clean_and_exact_buggy_classification(tmp_path: Path) -> None:
    shield = ClientPathShield(allowed_roots=(tmp_path,))
    manifest = generate_dual_workload(
        seed=42, num_rows=100_000, num_api_requests=100, output_dir=tmp_path / "wl", shield=shield
    )
    engine = StreamingDiffEngine(shield=shield)

    clean_report = engine.diff_duckdb_tables(
        manifest.legacy_db_path, manifest.candidate_clean_db_path
    )
    assert clean_report.parity_passed is True
    assert clean_report.total_legacy_rows == 100_000
    assert clean_report.total_candidate_rows == 100_000
    assert clean_report.divergent_buckets == ()
    assert clean_report.discrepancies == ()
    assert clean_report.elapsed_ms < 5000.0

    buggy_report = engine.diff_duckdb_tables(
        manifest.legacy_db_path, manifest.candidate_buggy_db_path
    )
    assert buggy_report.parity_passed is False
    assert buggy_report.elapsed_ms < 5000.0
    assert buggy_report.critical_financial_mismatches == 13  # 5 float + 5 tz + 3 fanout

    by_category: dict[str, set[str]] = defaultdict(set)
    for rec in buggy_report.discrepancies:
        by_category[rec.category.value].add(rec.entity_key)

    for cat in (
        "FLOAT_IEEE754_DRIFT",
        "TIMEZONE_BOUNDARY_SHIFT",
        "MISSING_JOIN_CARDINALITY_FANOUT",
        "NULL_VS_EMPTY_SEMANTIC_DRIFT",
        "STATUS_ENUM_MAPPING_GAP",
    ):
        assert by_category[cat] == set(manifest.planted_defects[cat])

    api_rows: list[dict[str, Any]] = [
        json.loads(line)
        for line in manifest.api_workload_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    lat_findings = DiffRootCauseClassifier().classify_api_workload_latencies(api_rows)
    assert {f.entity_key for f in lat_findings} == set(
        manifest.planted_defects["LATENCY_P95_REGRESSION"]
    )
