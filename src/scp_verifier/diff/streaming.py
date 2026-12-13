"""Streaming DuckDB hash-bucket diff engine for 100k+ row parity verification."""

from __future__ import annotations

import re
import time
from collections import defaultdict
from collections.abc import Collection
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import duckdb

from scp_verifier.diff.classifier import DiffRootCauseClassifier, DiscrepancyRecord, Severity
from scp_verifier.replay.canonicalizer import ParityPolicy
from scp_verifier.shield.path_shield import ClientPathShield

_IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _safe_ident(name: str) -> str:
    if not _IDENTIFIER_RE.match(name):
        raise ValueError(f"Unsafe SQL identifier rejected: {name!r}")
    return name


@dataclass(frozen=True, slots=True)
class BucketSummary:
    """Aggregated hash-bucket signature comparison."""

    bucket_id: int
    legacy_count: int
    candidate_count: int
    legacy_checksum: str
    candidate_checksum: str
    divergent: bool


@dataclass(frozen=True, slots=True)
class StreamingDiffReport:
    """Full diff report with bucket stats and classified root-cause discrepancies."""

    total_legacy_rows: int
    total_candidate_rows: int
    num_buckets: int
    divergent_buckets: tuple[int, ...]
    discrepancies: tuple[DiscrepancyRecord, ...]
    counts_by_category: dict[str, int]
    critical_financial_mismatches: int
    contract_drift_count: int
    parity_passed: bool
    elapsed_ms: float


class StreamingDiffEngine:
    """Partitions DuckDB tables into hash-buckets and drills down only into divergent buckets."""

    def __init__(
        self,
        *,
        policy: ParityPolicy | None = None,
        classifier: DiffRootCauseClassifier | None = None,
        shield: ClientPathShield | None = None,
    ) -> None:
        self._policy = policy or ParityPolicy()
        self._classifier = classifier or DiffRootCauseClassifier(policy=self._policy)
        self._shield = shield or ClientPathShield()

    @staticmethod
    def _bucket_agg_sql(
        db_alias: str,
        table: str,
        key_col: str,
        row_sig_expr: str,
        num_buckets: int,
    ) -> str:
        return (
            f"SELECT "
            f"CAST(hash(CAST({key_col} AS VARCHAR)) % {num_buckets} AS INTEGER) AS bucket_id, "
            f"COUNT(*) AS cnt, "
            f"CAST(bit_xor(hash({row_sig_expr})) AS VARCHAR) AS xor_h, "
            f"CAST(SUM(CAST(hash({row_sig_expr}) AS HUGEINT)) AS VARCHAR) AS sum_h "
            f"FROM {db_alias}.{table} "
            f"GROUP BY 1"
        )

    def diff_duckdb_tables(
        self,
        legacy_db: Path | str,
        candidate_db: Path | str,
        *,
        table_name: str = "ledger_entries",
        key_column: str = "entry_id",
        monetary_fields: Collection[str] = ("amount_brl",),
        status_fields: Collection[str] = ("status_code",),
        num_buckets: int | None = None,
    ) -> StreamingDiffReport:
        """Compare two read-only DuckDB tables in O(divergences) working memory."""
        safe_table = _safe_ident(table_name)
        safe_key = _safe_ident(key_column)
        buckets = num_buckets or self._policy.hash_buckets
        if buckets < 1:
            raise ValueError("num_buckets must be >= 1")

        leg_path = self._shield.validate_read(legacy_db)
        cand_path = self._shield.validate_read(candidate_db)

        started = time.perf_counter()
        conn = duckdb.connect(":memory:")
        try:
            leg_escaped = leg_path.as_posix().replace("'", "''")
            cand_escaped = cand_path.as_posix().replace("'", "''")
            conn.execute(f"ATTACH '{leg_escaped}' AS legacy_db (READ_ONLY)")
            conn.execute(f"ATTACH '{cand_escaped}' AS cand_db (READ_ONLY)")

            desc_rows = conn.execute(f"DESCRIBE legacy_db.{safe_table}").fetchall()
            all_cols = [_safe_ident(str(r[0])) for r in desc_rows]
            compare_cols = sorted(
                c for c in all_cols if c not in self._policy.volatile_fields_allowlist
            )
            col_exprs = [f"COALESCE(CAST({c} AS VARCHAR), '<NULL>')" for c in compare_cols]
            row_sig_expr = f"concat_ws('|', {', '.join(col_exprs)})"

            leg_agg = {
                int(r[0]): (int(r[1]), f"{r[2]}:{r[3]}")
                for r in conn.execute(
                    self._bucket_agg_sql("legacy_db", safe_table, safe_key, row_sig_expr, buckets)
                ).fetchall()
            }
            cand_agg = {
                int(r[0]): (int(r[1]), f"{r[2]}:{r[3]}")
                for r in conn.execute(
                    self._bucket_agg_sql("cand_db", safe_table, safe_key, row_sig_expr, buckets)
                ).fetchall()
            }

            total_legacy = sum(v[0] for v in leg_agg.values())
            total_cand = sum(v[0] for v in cand_agg.values())

            divergent_buckets: list[int] = []
            for b_id in sorted(set(leg_agg) | set(cand_agg)):
                if leg_agg.get(b_id) != cand_agg.get(b_id):
                    divergent_buckets.append(b_id)

            discrepancies: list[DiscrepancyRecord] = []
            if divergent_buckets:
                b_list = ", ".join(str(b) for b in divergent_buckets)
                bucket_expr = f"CAST(hash(CAST({safe_key} AS VARCHAR)) % {buckets} AS INTEGER)"
                diff_keys_sql = f"""
                    WITH l AS (
                        SELECT
                            CAST({safe_key} AS VARCHAR) AS k,
                            {bucket_expr} AS b_id,
                            COUNT(*) AS cnt,
                            CAST(SUM(CAST(hash({row_sig_expr}) AS HUGEINT)) AS VARCHAR) AS sum_h
                        FROM legacy_db.{safe_table}
                        WHERE {bucket_expr} IN ({b_list})
                        GROUP BY 1, 2
                    ),
                    c AS (
                        SELECT
                            CAST({safe_key} AS VARCHAR) AS k,
                            {bucket_expr} AS b_id,
                            COUNT(*) AS cnt,
                            CAST(SUM(CAST(hash({row_sig_expr}) AS HUGEINT)) AS VARCHAR) AS sum_h
                        FROM cand_db.{safe_table}
                        WHERE {bucket_expr} IN ({b_list})
                        GROUP BY 1, 2
                    )
                    SELECT COALESCE(l.k, c.k) AS k, COALESCE(l.b_id, c.b_id) AS b_id
                    FROM l
                    FULL OUTER JOIN c ON l.k = c.k
                    WHERE l.cnt IS DISTINCT FROM c.cnt OR l.sum_h IS DISTINCT FROM c.sum_h
                    ORDER BY 1
                """
                bad_keys = [
                    (str(row[0]), int(row[1]))
                    for row in conn.execute(diff_keys_sql).fetchall()
                ]

                if bad_keys:
                    key_bucket_map = dict(bad_keys)
                    key_params = [k for k, _ in bad_keys]
                    ph = ", ".join("?" for _ in key_params)
                    cols_sql = ", ".join(compare_cols)

                    leg_cur = conn.execute(
                        f"SELECT {cols_sql} FROM legacy_db.{safe_table} "
                        f"WHERE CAST({safe_key} AS VARCHAR) IN ({ph})",
                        key_params,
                    )
                    leg_rows_by_key: dict[str, list[dict[str, Any]]] = defaultdict(list)
                    for row in leg_cur.fetchall():
                        mapped = dict(zip(compare_cols, row, strict=True))
                        leg_rows_by_key[str(mapped[safe_key])].append(mapped)

                    cand_cur = conn.execute(
                        f"SELECT {cols_sql} FROM cand_db.{safe_table} "
                        f"WHERE CAST({safe_key} AS VARCHAR) IN ({ph})",
                        key_params,
                    )
                    cand_rows_by_key: dict[str, list[dict[str, Any]]] = defaultdict(list)
                    for row in cand_cur.fetchall():
                        mapped = dict(zip(compare_cols, row, strict=True))
                        cand_rows_by_key[str(mapped[safe_key])].append(mapped)

                    for k, _ in bad_keys:
                        discrepancies.extend(
                            self._classifier.classify_row_mismatch(
                                k,
                                leg_rows_by_key.get(k, []),
                                cand_rows_by_key.get(k, []),
                                bucket_id=key_bucket_map[k],
                                monetary_fields=monetary_fields,
                                status_fields=status_fields,
                            )
                        )
        finally:
            conn.close()

        elapsed_ms = (time.perf_counter() - started) * 1000.0
        counts_by_cat: dict[str, int] = defaultdict(int)
        for rec in discrepancies:
            counts_by_cat[rec.category.value] += 1

        critical_count = sum(1 for d in discrepancies if d.severity == Severity.CRITICAL)
        drift_count = len(discrepancies)
        parity_passed = drift_count == 0 and total_legacy == total_cand

        return StreamingDiffReport(
            total_legacy_rows=total_legacy,
            total_candidate_rows=total_cand,
            num_buckets=buckets,
            divergent_buckets=tuple(divergent_buckets),
            discrepancies=tuple(discrepancies),
            counts_by_category=dict(sorted(counts_by_cat.items())),
            critical_financial_mismatches=critical_count,
            contract_drift_count=drift_count,
            parity_passed=parity_passed,
            elapsed_ms=round(elapsed_ms, 3),
        )
