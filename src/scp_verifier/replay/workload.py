"""Deterministic synthetic dual-workload generator (seed=42) for SQL and REST replay."""

from __future__ import annotations

import json
import random
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any

import duckdb

from scp_verifier.shield.path_shield import ClientPathShield


@dataclass(frozen=True, slots=True)
class WorkloadManifest:
    """Locations and planted defect inventory for a generated dual workload."""

    seed: int
    row_count: int
    api_request_count: int
    output_dir: Path
    legacy_db_path: Path
    candidate_clean_db_path: Path
    candidate_buggy_db_path: Path
    api_workload_path: Path
    planted_defects_path: Path
    planted_defects: dict[str, list[str]]


def _build_base_sql_in_duckdb(
    db_path: Path,
    *,
    seed: int,
    num_rows: int,
    request_prefix: str,
    generated_at_offset_sec: int,
) -> None:
    """Materialize synthetic ledger_entries deterministically via DuckDB range()."""
    for suffix in ("", ".wal"):
        candidate = Path(f"{db_path}{suffix}")
        if candidate.exists():
            candidate.unlink()

    base_ts = datetime(2026, 1, 15, 14, 0, 0, tzinfo=UTC) + timedelta(
        seconds=generated_at_offset_sec
    )
    gen_ts_iso = base_ts.isoformat()

    conn = duckdb.connect(str(db_path))
    try:
        conn.execute(
            "CREATE TABLE ledger_entries ("
            "entry_id VARCHAR NOT NULL, account_id VARCHAR NOT NULL, "
            "amount_brl DECIMAL(18, 4) NOT NULL, event_ts_utc VARCHAR NOT NULL, "
            "business_date VARCHAR NOT NULL, status_code VARCHAR NOT NULL, "
            "notes VARCHAR, request_id VARCHAR NOT NULL, generated_at VARCHAR NOT NULL)"
        )
        conn.execute(
            """
            INSERT INTO ledger_entries
            SELECT
                printf('ENT-%07d', i) AS entry_id,
                printf('ACC-%04d', ((i + ?) % 500) + 1) AS account_id,
                CAST(((i * 137 + ?) % 950000 + 100) AS DECIMAL(18, 4)) / 100 AS amount_brl,
                strftime(
                    TIMESTAMPTZ '2026-01-15 16:00:00+00:00' + ((i % 48) * INTERVAL '15 minutes'),
                    '%Y-%m-%dT%H:%M:%SZ',
                ) AS event_ts_utc,
                '2026-01-15' AS business_date,
                CASE (i % 3) WHEN 0 THEN '200' WHEN 1 THEN '201' ELSE '202' END AS status_code,
                CASE WHEN (i % 10) = 0 THEN NULL ELSE printf('tx_note_%d', i % 97) END AS notes,
                printf('%s-%07d', ?, i) AS request_id,
                ? AS generated_at
            FROM range(1, ? + 1) AS t(i)
            """,
            [seed, seed * 17, request_prefix, gen_ts_iso, num_rows],
        )
    finally:
        conn.close()


def _select_defect_indices(num_rows: int, *, seed: int) -> dict[str, list[int]]:
    """Pick deterministic distinct row indices for all 5 SQL defect categories."""
    if num_rows < 25:
        raise ValueError("num_rows must be >= 25 to plant all defect categories cleanly.")

    rng = random.Random(seed)
    pool = rng.sample(range(10, num_rows + 1), k=min(23, num_rows - 9))
    # Ensure indices align with expected preconditions (e.g., notes IS NULL on % 10 == 0)
    null_candidates = [i for i in range(10, num_rows + 1, 10) if i not in pool[:13]]
    if len(null_candidates) < 5:
        null_candidates = [i for i in range(10, num_rows + 1, 10)][:5]
    null_indices = sorted(null_candidates[:5])

    used = set(null_indices)
    remaining = [idx for idx in pool if idx not in used]
    return {
        "FLOAT_IEEE754_DRIFT": sorted(remaining[0:5]),
        "TIMEZONE_BOUNDARY_SHIFT": sorted(remaining[5:10]),
        "MISSING_JOIN_CARDINALITY_FANOUT": sorted(remaining[10:13]),
        "NULL_VS_EMPTY_SEMANTIC_DRIFT": null_indices,
        "STATUS_ENUM_MAPPING_GAP": sorted(remaining[13:18]),
    }


def _apply_tz_boundary_timestamps(db_path: Path, tz_indices: list[int]) -> None:
    """Set target entries to 23:30 America/Manaus (03:30 UTC D+1) with D business_date."""
    conn = duckdb.connect(str(db_path))
    try:
        entry_ids = [f"ENT-{i:07d}" for i in tz_indices]
        placeholders = ", ".join("?" for _ in entry_ids)
        conn.execute(
            f"""
            UPDATE ledger_entries
            SET event_ts_utc = '2026-01-16T03:30:00Z',
                business_date = '2026-01-15'
            WHERE entry_id IN ({placeholders})
            """,
            entry_ids,
        )
    finally:
        conn.close()


def _plant_sql_defects(db_path: Path, defect_indices: dict[str, list[int]]) -> None:
    """Inject deterministic bugs into candidate_buggy.duckdb."""
    mutations = (
        (
            defect_indices["FLOAT_IEEE754_DRIFT"],
            "UPDATE ledger_entries SET amount_brl = amount_brl + CAST('0.0100' AS DECIMAL(18, 4)) "
            "WHERE entry_id IN ({ph})",
        ),
        (
            defect_indices["TIMEZONE_BOUNDARY_SHIFT"],
            "UPDATE ledger_entries SET business_date = '2026-01-16' WHERE entry_id IN ({ph})",
        ),
        (
            defect_indices["NULL_VS_EMPTY_SEMANTIC_DRIFT"],
            "UPDATE ledger_entries SET notes = '' WHERE entry_id IN ({ph})",
        ),
        (
            defect_indices["STATUS_ENUM_MAPPING_GAP"],
            "UPDATE ledger_entries SET status_code = 'SETTLED_V2' WHERE entry_id IN ({ph})",
        ),
    )
    conn = duckdb.connect(str(db_path))
    try:
        for idxs, sql_stmt in mutations:
            ids = [f"ENT-{i:07d}" for i in idxs]
            conn.execute(sql_stmt.format(ph=", ".join("?" for _ in ids)), ids)

        fanout_ids = [f"ENT-{i:07d}" for i in defect_indices["MISSING_JOIN_CARDINALITY_FANOUT"]]
        ph_fanout = ", ".join("?" for _ in fanout_ids)
        conn.execute(
            f"INSERT INTO ledger_entries "
            f"SELECT * FROM ledger_entries WHERE entry_id IN ({ph_fanout})",
            fanout_ids,
        )
    finally:
        conn.close()


def _build_api_workload(
    api_path: Path, *, seed: int, num_api_requests: int
) -> list[str]:
    """Generate deterministic REST shadow requests with legacy, clean, and buggy responses."""
    rng = random.Random(seed + 1000)
    latency_defect_ids: list[str] = []
    lines: list[str] = []

    for idx in range(1, num_api_requests + 1):
        req_key = f"API-{idx:04d}"
        is_mutation = (idx % 4) == 0
        method = "POST" if is_mutation and (idx % 8) == 0 else ("PUT" if is_mutation else "GET")
        path = (
            "/api/v1/charge"
            if method == "POST"
            else (f"/api/v1/invoice/{req_key}" if method == "PUT" else f"/api/v1/ledger/{req_key}")
        )
        cents = rng.randint(1000, 250000)
        amount_dec = Decimal(cents) / Decimal("100")
        amount_str = f"{amount_dec:.4f}"

        legacy_ms = 20 + (idx % 15)
        clean_ms = legacy_ms + (idx % 3)
        is_latency_bug = idx in (12, 36, 72) and idx <= num_api_requests
        buggy_ms = legacy_ms * 7 if is_latency_bug else clean_ms
        if is_latency_bug:
            latency_defect_ids.append(req_key)

        record: dict[str, Any] = {
            "sequence": idx,
            "request_key": req_key,
            "method": method,
            "path": path,
            "body": {"account_id": f"ACC-{(idx % 50) + 1:04d}", "amount_brl": amount_str}
            if is_mutation
            else None,
            "legacy_response": {
                "status_code": 200,
                "request_id": f"leg-{seed}-{idx:04d}",
                "generated_at": "2026-01-15T14:00:00Z",
                "amount_brl": amount_str,
                "business_date": "2026-01-15",
                "latency_ms": legacy_ms,
            },
            "candidate_clean_response": {
                "status_code": 200,
                "request_id": f"cand-{seed}-{idx:04d}",
                "generated_at": "2026-01-15T14:00:01Z",
                "amount_brl": amount_str,
                "business_date": "2026-01-15",
                "latency_ms": clean_ms,
            },
            "candidate_buggy_response": {
                "status_code": 200,
                "request_id": f"bug-{seed}-{idx:04d}",
                "generated_at": "2026-01-15T14:00:01Z",
                "amount_brl": f"{(amount_dec + Decimal('0.01')):.4f}"
                if idx == 5
                else amount_str,
                "business_date": "2026-01-15",
                "latency_ms": buggy_ms,
            },
        }
        lines.append(json.dumps(record, sort_keys=True, separators=(",", ":")))

    api_path.write_bytes(("\n".join(lines) + "\n").encode("utf-8"))
    return latency_defect_ids


def generate_dual_workload(
    *,
    seed: int = 42,
    num_rows: int = 100_000,
    num_api_requests: int = 100,
    output_dir: Path | None = None,
    shield: ClientPathShield | None = None,
) -> WorkloadManifest:
    """Materialize deterministic legacy, clean, and buggy datasets for shadow parity testing."""
    active_shield = shield or ClientPathShield()
    target_dir = output_dir or (active_shield.state_dir / "workloads" / f"seed_{seed}")
    safe_dir = active_shield.validate_write(target_dir)
    safe_dir.mkdir(parents=True, exist_ok=True)

    legacy_db = active_shield.validate_write(safe_dir / "legacy.duckdb")
    clean_db = active_shield.validate_write(safe_dir / "candidate_clean.duckdb")
    buggy_db = active_shield.validate_write(safe_dir / "candidate_buggy.duckdb")
    api_path = active_shield.validate_write(safe_dir / "api_workload.jsonl")
    defects_path = active_shield.validate_write(safe_dir / "planted_defects.json")

    defect_indices = _select_defect_indices(num_rows, seed=seed)
    tz_indices = defect_indices["TIMEZONE_BOUNDARY_SHIFT"]

    _build_base_sql_in_duckdb(
        legacy_db,
        seed=seed,
        num_rows=num_rows,
        request_prefix="leg-req",
        generated_at_offset_sec=0,
    )
    _apply_tz_boundary_timestamps(legacy_db, tz_indices)

    _build_base_sql_in_duckdb(
        clean_db,
        seed=seed,
        num_rows=num_rows,
        request_prefix="cand-req",
        generated_at_offset_sec=1,
    )
    _apply_tz_boundary_timestamps(clean_db, tz_indices)

    _build_base_sql_in_duckdb(
        buggy_db,
        seed=seed,
        num_rows=num_rows,
        request_prefix="bug-req",
        generated_at_offset_sec=1,
    )
    _apply_tz_boundary_timestamps(buggy_db, tz_indices)
    _plant_sql_defects(buggy_db, defect_indices)

    latency_ids = _build_api_workload(
        api_path, seed=seed, num_api_requests=num_api_requests
    )

    planted_defects: dict[str, list[str]] = {
        cat: [f"ENT-{i:07d}" for i in idxs] for cat, idxs in defect_indices.items()
    }
    planted_defects["LATENCY_P95_REGRESSION"] = latency_ids

    manifest_payload: dict[str, Any] = {
        "seed": seed,
        "row_count": num_rows,
        "api_request_count": num_api_requests,
        "planted_defects": planted_defects,
    }
    defects_path.write_bytes(
        (json.dumps(manifest_payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
    )

    return WorkloadManifest(
        seed=seed,
        row_count=num_rows,
        api_request_count=num_api_requests,
        output_dir=safe_dir,
        legacy_db_path=legacy_db,
        candidate_clean_db_path=clean_db,
        candidate_buggy_db_path=buggy_db,
        api_workload_path=api_path,
        planted_defects_path=defects_path,
        planted_defects=planted_defects,
    )


def manifest_to_dict(manifest: WorkloadManifest) -> dict[str, Any]:
    """Serialize WorkloadManifest with POSIX path strings."""
    raw = asdict(manifest)
    for key, value in list(raw.items()):
        if isinstance(value, Path):
            raw[key] = value.as_posix()
    return raw
