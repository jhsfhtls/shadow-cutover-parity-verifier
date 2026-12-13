"""Dual-run ShadowReplayEngine for parallel SQL and HTTP REST parity verification."""

from __future__ import annotations

import math
import uuid
from collections import defaultdict
from collections.abc import Collection, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from decimal import ROUND_HALF_EVEN, Decimal
from typing import Any

from scp_verifier.replay.canonicalizer import Canonicalizer
from scp_verifier.replay.targets import (
    HTTPExecutionResult,
    HTTPTarget,
    SQLExecutionResult,
    SQLTarget,
)


@dataclass(frozen=True, slots=True)
class TelemetrySpan:
    """Lightweight OTel-aligned span record (POP_T_048)."""

    trace_id: str
    span_id: str
    stage: str
    target: str
    latency_ms: float
    status: str


@dataclass(frozen=True, slots=True)
class SQLReplayPairResult:
    """Dual SQL execution outputs with canonicalized rows and mismatched keys."""

    legacy: SQLExecutionResult
    candidate: SQLExecutionResult
    legacy_canonical: tuple[dict[str, Any], ...]
    candidate_canonical: tuple[dict[str, Any], ...]
    parity_match: bool
    mismatched_keys: tuple[str, ...]
    telemetry: tuple[TelemetrySpan, ...]


@dataclass(frozen=True, slots=True)
class APIReplayItemResult:
    """Single HTTP request/response parity comparison."""

    request_key: str
    method: str
    path: str
    legacy: HTTPExecutionResult
    candidate: HTTPExecutionResult
    legacy_canonical: dict[str, Any]
    candidate_canonical: dict[str, Any]
    parity_match: bool
    intercepted_mutation: bool
    telemetry: tuple[TelemetrySpan, ...]


@dataclass(frozen=True, slots=True)
class APIReplayBatchSummary:
    """Aggregated HTTP batch replay metrics including P95 latency regression."""

    total_requests: int
    matched_count: int
    mismatched_count: int
    intercepted_mutations_count: int
    legacy_p95_ms: float
    candidate_p95_ms: float
    p95_regression_ratio: Decimal
    items: tuple[APIReplayItemResult, ...]


def compute_p95_ms(latencies: Sequence[float]) -> float:
    """Compute deterministic nearest-rank 95th percentile latency in milliseconds."""
    if not latencies:
        return 0.0
    ordered = sorted(float(v) for v in latencies)
    rank = max(1, math.ceil(0.95 * len(ordered)))
    return ordered[rank - 1]


class ShadowReplayEngine:
    """Executes isolated dual-run shadow replay against legacy and candidate targets."""

    def __init__(
        self,
        *,
        canonicalizer: Canonicalizer | None = None,
        trace_id: str | None = None,
    ) -> None:
        self._canonicalizer = canonicalizer or Canonicalizer()
        self._trace_id = trace_id or uuid.uuid4().hex

    @property
    def canonicalizer(self) -> Canonicalizer:
        return self._canonicalizer

    def _new_span(self, stage: str, target: str, latency_ms: float, status: str) -> TelemetrySpan:
        return TelemetrySpan(
            trace_id=self._trace_id,
            span_id=uuid.uuid4().hex[:16],
            stage=stage,
            target=target,
            latency_ms=round(latency_ms, 4),
            status=status,
        )

    def replay_sql(
        self,
        legacy: SQLTarget,
        candidate: SQLTarget,
        query: str,
        *,
        key_field: str = "entry_id",
        monetary_fields: Collection[str] = ("amount_brl",),
        timestamp_fields: Collection[str] = ("event_ts_utc",),
    ) -> SQLReplayPairResult:
        """Run a read-only SQL query on both targets in parallel and compare canonicalized rows."""
        with ThreadPoolExecutor(max_workers=2) as pool:
            fut_legacy = pool.submit(legacy.execute, query)
            fut_cand = pool.submit(candidate.execute, query)
            leg_res = fut_legacy.result()
            cand_res = fut_cand.result()

        leg_canon = tuple(
            self._canonicalizer.canonicalize_record(
                row, monetary_fields=monetary_fields, timestamp_fields=timestamp_fields
            )
            for row in leg_res.rows
        )
        cand_canon = tuple(
            self._canonicalizer.canonicalize_record(
                row, monetary_fields=monetary_fields, timestamp_fields=timestamp_fields
            )
            for row in cand_res.rows
        )

        leg_grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
        cand_grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for row in leg_canon:
            leg_grouped[str(row.get(key_field, ""))].append(row)
        for row in cand_canon:
            cand_grouped[str(row.get(key_field, ""))].append(row)

        all_keys = sorted(set(leg_grouped) | set(cand_grouped))
        mismatched = tuple(k for k in all_keys if leg_grouped.get(k) != cand_grouped.get(k))
        parity = len(mismatched) == 0 and leg_res.row_count == cand_res.row_count

        spans = (
            self._new_span("sql_replay", legacy.name, leg_res.elapsed_ms, "OK"),
            self._new_span(
                "sql_replay",
                candidate.name,
                cand_res.elapsed_ms,
                "OK" if parity else "PARITY_MISMATCH",
            ),
        )
        return SQLReplayPairResult(
            legacy=leg_res,
            candidate=cand_res,
            legacy_canonical=leg_canon,
            candidate_canonical=cand_canon,
            parity_match=parity,
            mismatched_keys=mismatched,
            telemetry=spans,
        )

    def replay_api_batch(
        self,
        legacy: HTTPTarget,
        candidate: HTTPTarget,
        requests: Sequence[Mapping[str, Any]],
        *,
        monetary_fields: Collection[str] = ("amount_brl",),
        timestamp_fields: Collection[str] = ("event_ts_utc",),
    ) -> APIReplayBatchSummary:
        """Replay HTTP requests concurrently against both targets with dry-run mutation safety."""
        items: list[APIReplayItemResult] = []
        leg_latencies: list[float] = []
        cand_latencies: list[float] = []
        intercepted_count = 0

        with ThreadPoolExecutor(max_workers=2) as pool:
            for req in requests:
                req_key = str(req.get("request_key", ""))
                method = str(req["method"]).upper()
                path = str(req["path"])
                headers = req.get("headers")
                body = req.get("body")

                fut_leg = pool.submit(
                    legacy.send, method, path, headers=headers, json_body=body
                )
                fut_cand = pool.submit(
                    candidate.send, method, path, headers=headers, json_body=body
                )
                leg_res = fut_leg.result()
                cand_res = fut_cand.result()

                leg_canon = self._canonicalizer.canonicalize_record(
                    leg_res.payload,
                    monetary_fields=monetary_fields,
                    timestamp_fields=timestamp_fields,
                )
                cand_canon = self._canonicalizer.canonicalize_record(
                    cand_res.payload,
                    monetary_fields=monetary_fields,
                    timestamp_fields=timestamp_fields,
                )

                intercepted = (
                    leg_res.intercepted_mutation is not None
                    or cand_res.intercepted_mutation is not None
                )
                if intercepted:
                    intercepted_count += 1

                parity = (
                    leg_res.status_code == cand_res.status_code
                    and leg_canon == cand_canon
                )
                leg_latencies.append(leg_res.elapsed_ms)
                cand_latencies.append(cand_res.elapsed_ms)

                spans = (
                    self._new_span("http_replay", legacy.name, leg_res.elapsed_ms, "OK"),
                    self._new_span(
                        "http_replay",
                        candidate.name,
                        cand_res.elapsed_ms,
                        "OK" if parity else "PARITY_MISMATCH",
                    ),
                )
                items.append(
                    APIReplayItemResult(
                        request_key=req_key,
                        method=method,
                        path=path,
                        legacy=leg_res,
                        candidate=cand_res,
                        legacy_canonical=leg_canon,
                        candidate_canonical=cand_canon,
                        parity_match=parity,
                        intercepted_mutation=intercepted,
                        telemetry=spans,
                    )
                )

        leg_p95 = compute_p95_ms(leg_latencies)
        cand_p95 = compute_p95_ms(cand_latencies)
        if leg_p95 <= 0.0:
            ratio = Decimal("0.0000")
        else:
            ratio = (Decimal(str(cand_p95)) / Decimal(str(leg_p95))).quantize(
                Decimal("0.0001"), rounding=ROUND_HALF_EVEN
            )

        matched = sum(1 for item in items if item.parity_match)
        return APIReplayBatchSummary(
            total_requests=len(items),
            matched_count=matched,
            mismatched_count=len(items) - matched,
            intercepted_mutations_count=intercepted_count,
            legacy_p95_ms=leg_p95,
            candidate_p95_ms=cand_p95,
            p95_regression_ratio=ratio,
            items=tuple(items),
        )
