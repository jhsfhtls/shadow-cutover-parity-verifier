"""Deterministic 6-category FDE root-cause classifier for cutover discrepancies."""

from __future__ import annotations

from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from datetime import date
from decimal import ROUND_HALF_EVEN, Decimal
from enum import StrEnum
from typing import Any

from scp_verifier.replay.canonicalizer import Canonicalizer, ParityPolicy


class RootCauseCategory(StrEnum):
    """Actionable FDE discrepancy taxonomy."""

    FLOAT_IEEE754_DRIFT = "FLOAT_IEEE754_DRIFT"
    TIMEZONE_BOUNDARY_SHIFT = "TIMEZONE_BOUNDARY_SHIFT"
    MISSING_JOIN_CARDINALITY_FANOUT = "MISSING_JOIN_CARDINALITY_FANOUT"
    NULL_VS_EMPTY_SEMANTIC_DRIFT = "NULL_VS_EMPTY_SEMANTIC_DRIFT"
    STATUS_ENUM_MAPPING_GAP = "STATUS_ENUM_MAPPING_GAP"
    LATENCY_P95_REGRESSION = "LATENCY_P95_REGRESSION"
    UNKNOWN_CONTRACT_DRIFT = "UNKNOWN_CONTRACT_DRIFT"


class Severity(StrEnum):
    """Severity level controlling fail-closed cutover gates."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"


@dataclass(frozen=True, slots=True)
class DiscrepancyRecord:
    """Single classified discrepancy with PT-BR diagnostic message for FDE triage."""

    entity_key: str
    field_name: str
    legacy_value: str | None
    candidate_value: str | None
    category: RootCauseCategory
    severity: Severity
    diagnosis_pt_br: str
    bucket_id: int | None = None


class DiffRootCauseClassifier:
    """Classifies SQL row mismatches and P95 latency regressions deterministically."""

    def __init__(
        self,
        *,
        policy: ParityPolicy | None = None,
        canonicalizer: Canonicalizer | None = None,
    ) -> None:
        self._canonicalizer = canonicalizer or Canonicalizer(policy)
        self._policy = self._canonicalizer.policy

    def _is_timezone_shift(
        self,
        leg_row: Mapping[str, Any],
        cand_row: Mapping[str, Any],
        leg_val: Any,
        cand_val: Any,
    ) -> bool:
        if not isinstance(leg_val, str) or not isinstance(cand_val, str):
            return False
        ts_val = leg_row.get("event_ts_utc") or cand_row.get("event_ts_utc")
        if ts_val is not None:
            try:
                _, ref_date = self._canonicalizer.normalize_timestamp(
                    ts_val, target_tz=self._policy.reference_timezone
                )
                _, utc_date = self._canonicalizer.normalize_timestamp(ts_val, target_tz="UTC")
                if leg_val == ref_date and cand_val == utc_date and ref_date != utc_date:
                    return True
            except (TypeError, ValueError):
                pass
        try:
            d_leg = date.fromisoformat(leg_val)
            d_cand = date.fromisoformat(cand_val)
            return abs((d_cand - d_leg).days) == 1
        except ValueError:
            return False

    def classify_row_mismatch(
        self,
        entity_key: str,
        legacy_rows: Sequence[Mapping[str, Any]],
        candidate_rows: Sequence[Mapping[str, Any]],
        *,
        bucket_id: int | None = None,
        monetary_fields: Collection[str] = ("amount_brl",),
        status_fields: Collection[str] = ("status_code",),
    ) -> list[DiscrepancyRecord]:
        """Classify row-level cardinality or field-level differences for an entity key."""
        if len(legacy_rows) != len(candidate_rows):
            return [
                DiscrepancyRecord(
                    entity_key=entity_key,
                    field_name="__row_count__",
                    legacy_value=str(len(legacy_rows)),
                    candidate_value=str(len(candidate_rows)),
                    category=RootCauseCategory.MISSING_JOIN_CARDINALITY_FANOUT,
                    severity=Severity.CRITICAL,
                    diagnosis_pt_br=(
                        f"Divergência de cardinalidade 1:N na chave '{entity_key}': "
                        f"legado={len(legacy_rows)} linha(s), candidato={len(candidate_rows)}."
                    ),
                    bucket_id=bucket_id,
                )
            ]

        if not legacy_rows:
            return []

        leg = legacy_rows[0]
        cand = candidate_rows[0]
        records: list[DiscrepancyRecord] = []

        all_fields = sorted(
            (set(leg.keys()) | set(cand.keys())) - self._policy.volatile_fields_allowlist
        )
        for field in all_fields:
            leg_val = leg.get(field)
            cand_val = cand.get(field)

            if field in monetary_fields:
                if leg_val is None and cand_val is None:
                    continue
                if leg_val is None or cand_val is None:
                    records.append(
                        DiscrepancyRecord(
                            entity_key=entity_key,
                            field_name=field,
                            legacy_value=None if leg_val is None else str(leg_val),
                            candidate_value=None if cand_val is None else str(cand_val),
                            category=RootCauseCategory.UNKNOWN_CONTRACT_DRIFT,
                            severity=Severity.CRITICAL,
                            diagnosis_pt_br=(
                                f"Campo monetário '{field}' nulo em apenas um lado "
                                f"na chave '{entity_key}'."
                            ),
                            bucket_id=bucket_id,
                        )
                    )
                    continue
                d_leg = self._canonicalizer.quantize_decimal(leg_val)
                d_cand = self._canonicalizer.quantize_decimal(cand_val)
                delta = abs(d_cand - d_leg)
                if delta == Decimal("0.0000"):
                    continue
                cat = (
                    RootCauseCategory.FLOAT_IEEE754_DRIFT
                    if delta <= Decimal("0.0500")
                    else RootCauseCategory.UNKNOWN_CONTRACT_DRIFT
                )
                records.append(
                    DiscrepancyRecord(
                        entity_key=entity_key,
                        field_name=field,
                        legacy_value=str(d_leg),
                        candidate_value=str(d_cand),
                        category=cat,
                        severity=Severity.CRITICAL,
                        diagnosis_pt_br=(
                            f"Divergência monetária de {delta} em '{field}' "
                            f"(legado={d_leg}, candidato={d_cand})."
                        ),
                        bucket_id=bucket_id,
                    )
                )
                continue

            if leg_val == cand_val:
                continue

            if field == "business_date" and self._is_timezone_shift(leg, cand, leg_val, cand_val):
                records.append(
                    DiscrepancyRecord(
                        entity_key=entity_key,
                        field_name=field,
                        legacy_value=str(leg_val),
                        candidate_value=str(cand_val),
                        category=RootCauseCategory.TIMEZONE_BOUNDARY_SHIFT,
                        severity=Severity.CRITICAL,
                        diagnosis_pt_br=(
                            f"Virada de data por fuso horário em '{field}': "
                            f"legado={leg_val} ({self._policy.reference_timezone}) "
                            f"vs candidato={cand_val}."
                        ),
                        bucket_id=bucket_id,
                    )
                )
            elif (leg_val is None and cand_val == "") or (leg_val == "" and cand_val is None):
                records.append(
                    DiscrepancyRecord(
                        entity_key=entity_key,
                        field_name=field,
                        legacy_value=None if leg_val is None else str(leg_val),
                        candidate_value=None if cand_val is None else str(cand_val),
                        category=RootCauseCategory.NULL_VS_EMPTY_SEMANTIC_DRIFT,
                        severity=Severity.HIGH,
                        diagnosis_pt_br=(
                            f"Deriva semântica NULL vs string vazia em '{field}' "
                            f"na chave '{entity_key}'."
                        ),
                        bucket_id=bucket_id,
                    )
                )
            elif field in status_fields:
                records.append(
                    DiscrepancyRecord(
                        entity_key=entity_key,
                        field_name=field,
                        legacy_value=None if leg_val is None else str(leg_val),
                        candidate_value=None if cand_val is None else str(cand_val),
                        category=RootCauseCategory.STATUS_ENUM_MAPPING_GAP,
                        severity=Severity.HIGH,
                        diagnosis_pt_br=(
                            f"Gap de mapeamento de status/enum em '{field}': "
                            f"legado='{leg_val}' vs candidato='{cand_val}'."
                        ),
                        bucket_id=bucket_id,
                    )
                )
            else:
                records.append(
                    DiscrepancyRecord(
                        entity_key=entity_key,
                        field_name=field,
                        legacy_value=None if leg_val is None else str(leg_val),
                        candidate_value=None if cand_val is None else str(cand_val),
                        category=RootCauseCategory.UNKNOWN_CONTRACT_DRIFT,
                        severity=Severity.HIGH,
                        diagnosis_pt_br=(
                            f"Divergência contratual em '{field}': "
                            f"legado='{leg_val}' vs candidato='{cand_val}'."
                        ),
                        bucket_id=bucket_id,
                    )
                )

        return records

    def classify_latency_regression(
        self,
        legacy_p95_ms: float,
        candidate_p95_ms: float,
        *,
        entity_key: str = "API_BATCH_P95",
        threshold_ratio: Decimal | None = None,
    ) -> DiscrepancyRecord | None:
        """Flag candidate P95 latency exceeding the policy regression ratio."""
        if legacy_p95_ms <= 0.0:
            return None
        ratio = (Decimal(str(candidate_p95_ms)) / Decimal(str(legacy_p95_ms))).quantize(
            Decimal("0.0001"), rounding=ROUND_HALF_EVEN
        )
        limit = threshold_ratio or self._policy.p95_max_regression_ratio
        if ratio <= limit:
            return None
        return DiscrepancyRecord(
            entity_key=entity_key,
            field_name="latency_ms",
            legacy_value=f"{legacy_p95_ms:.2f}",
            candidate_value=f"{candidate_p95_ms:.2f}",
            category=RootCauseCategory.LATENCY_P95_REGRESSION,
            severity=Severity.HIGH,
            diagnosis_pt_br=(
                f"Regressão de latência P95 em '{entity_key}': "
                f"{candidate_p95_ms:.2f}ms vs {legacy_p95_ms:.2f}ms (razão {ratio}x > {limit}x)."
            ),
        )

    def classify_api_workload_latencies(
        self,
        records: Sequence[Mapping[str, Any]],
        *,
        candidate_key: str = "candidate_buggy_response",
        threshold_ratio: Decimal | None = None,
    ) -> list[DiscrepancyRecord]:
        """Inspect recorded API workload items for per-request latency regressions."""
        findings: list[DiscrepancyRecord] = []
        for item in records:
            leg_resp = item.get("legacy_response")
            cand_resp = item.get(candidate_key)
            if not isinstance(leg_resp, Mapping) or not isinstance(cand_resp, Mapping):
                continue
            leg_ms = float(leg_resp.get("latency_ms", 0.0))
            cand_ms = float(cand_resp.get("latency_ms", 0.0))
            rec = self.classify_latency_regression(
                leg_ms,
                cand_ms,
                entity_key=str(item.get("request_key", "API_ITEM")),
                threshold_ratio=threshold_ratio,
            )
            if rec is not None:
                findings.append(rec)
        return findings
