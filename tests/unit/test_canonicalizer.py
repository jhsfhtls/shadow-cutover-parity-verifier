"""Unit tests for Canonicalizer and ParityPolicy."""

from __future__ import annotations

from datetime import datetime
from decimal import Decimal
from pathlib import Path

import pytest

from scp_verifier.replay import Canonicalizer, ParityPolicy


def test_loads_catalog_policy_and_ignores_volatile_fields() -> None:
    policy_path = Path(__file__).resolve().parents[2] / "catalog" / "parity_policies.yaml"
    policy = ParityPolicy.from_yaml(policy_path)
    canon = Canonicalizer(policy)

    leg = {
        "request_id": "req-111",
        "trace_id": "tr-111",
        "generated_at": "2026-01-15T14:00:00Z",
        "amount_brl": Decimal("100.00"),
        "nested": {"server_timestamp": "123", "status": "200", "code": "A"},
        "items": [{"id": "2", "v": "b"}, {"id": "1", "v": "a"}],
    }
    cand = {
        "nested": {"code": "A", "status": "200", "server_timestamp": "999"},
        "items": [{"v": "a", "id": "1"}, {"v": "b", "id": "2"}],
        "amount_brl": "100.0000",
        "request_id": "req-999",
        "trace_id": "tr-999",
        "generated_at": "2026-01-15T14:00:05Z",
    }

    assert canon.canonical_sha256(leg, list_sort_keys={"items": "id"}) == canon.canonical_sha256(
        cand, list_sort_keys={"items": "id"}
    )


def test_decimal_quantization_detects_one_cent_and_rejects_float() -> None:
    canon = Canonicalizer()
    assert canon.quantize_decimal("100.005") == Decimal("100.0050")
    assert canon.quantize_decimal("100.00005") == Decimal("100.0000")  # ROUND_HALF_EVEN

    r1 = canon.canonicalize_record({"amount_brl": Decimal("100.0000")})
    r2 = canon.canonicalize_record({"amount_brl": Decimal("100.0100")})
    assert r1 != r2

    with pytest.raises(TypeError):
        canon.quantize_decimal(100.01)
    with pytest.raises(TypeError):
        canon.quantize_decimal(True)


def test_timezone_boundary_normalization_manaus_sp_utc() -> None:
    canon = Canonicalizer()
    utc_iso_manaus, date_manaus = canon.normalize_timestamp(
        "2026-01-16T03:30:00Z", target_tz="America/Manaus"
    )
    utc_iso_sp, date_sp = canon.normalize_timestamp(
        "2026-01-16T03:30:00Z", target_tz="America/Sao_Paulo"
    )
    utc_iso_utc, date_utc = canon.normalize_timestamp("2026-01-16T03:30:00Z", target_tz="UTC")

    assert utc_iso_manaus == utc_iso_sp == utc_iso_utc == "2026-01-16T03:30:00Z"
    assert date_manaus == "2026-01-15"
    assert date_sp == "2026-01-16"
    assert date_utc == "2026-01-16"

    with pytest.raises(ValueError):
        canon.normalize_timestamp(datetime(2026, 1, 16, 3, 30, 0))
    with pytest.raises(ValueError):
        canon.normalize_timestamp("2026-01-16T03:30:00Z", target_tz="Europe/London")
