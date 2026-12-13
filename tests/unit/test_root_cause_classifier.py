"""Unit tests for the 6-category DiffRootCauseClassifier."""

from __future__ import annotations

from decimal import Decimal

from scp_verifier.diff import DiffRootCauseClassifier, RootCauseCategory, Severity


def test_classifies_all_five_row_categories_and_unknown() -> None:
    clf = DiffRootCauseClassifier()

    # 1. FLOAT_IEEE754_DRIFT
    r1 = clf.classify_row_mismatch(
        "ENT-1",
        [{"entry_id": "ENT-1", "amount_brl": Decimal("100.0000")}],
        [{"entry_id": "ENT-1", "amount_brl": Decimal("100.0100")}],
    )
    assert len(r1) == 1
    assert r1[0].category == RootCauseCategory.FLOAT_IEEE754_DRIFT
    assert r1[0].severity == Severity.CRITICAL

    # 2. TIMEZONE_BOUNDARY_SHIFT
    ts = "2026-01-16T03:30:00Z"
    r2 = clf.classify_row_mismatch(
        "ENT-2",
        [{"entry_id": "ENT-2", "event_ts_utc": ts, "business_date": "2026-01-15"}],
        [{"entry_id": "ENT-2", "event_ts_utc": ts, "business_date": "2026-01-16"}],
    )
    assert r2[0].category == RootCauseCategory.TIMEZONE_BOUNDARY_SHIFT
    assert r2[0].severity == Severity.CRITICAL

    # 3. MISSING_JOIN_CARDINALITY_FANOUT
    r3 = clf.classify_row_mismatch(
        "ENT-3",
        [{"entry_id": "ENT-3"}],
        [{"entry_id": "ENT-3"}, {"entry_id": "ENT-3"}],
    )
    assert r3[0].category == RootCauseCategory.MISSING_JOIN_CARDINALITY_FANOUT
    assert r3[0].severity == Severity.CRITICAL

    # 4. NULL_VS_EMPTY_SEMANTIC_DRIFT
    r4 = clf.classify_row_mismatch(
        "ENT-4",
        [{"entry_id": "ENT-4", "notes": None}],
        [{"entry_id": "ENT-4", "notes": ""}],
    )
    assert r4[0].category == RootCauseCategory.NULL_VS_EMPTY_SEMANTIC_DRIFT
    assert r4[0].severity == Severity.HIGH

    # 5. STATUS_ENUM_MAPPING_GAP
    r5 = clf.classify_row_mismatch(
        "ENT-5",
        [{"entry_id": "ENT-5", "status_code": "200"}],
        [{"entry_id": "ENT-5", "status_code": "SETTLED_V2"}],
    )
    assert r5[0].category == RootCauseCategory.STATUS_ENUM_MAPPING_GAP
    assert r5[0].severity == Severity.HIGH

    # 6. UNKNOWN_CONTRACT_DRIFT
    r6 = clf.classify_row_mismatch(
        "ENT-6",
        [{"entry_id": "ENT-6", "account_id": "ACC-0001"}],
        [{"entry_id": "ENT-6", "account_id": "ACC-9999"}],
    )
    assert r6[0].category == RootCauseCategory.UNKNOWN_CONTRACT_DRIFT


def test_classifies_latency_p95_regression() -> None:
    clf = DiffRootCauseClassifier()
    assert clf.classify_latency_regression(20.0, 24.0) is None
    finding = clf.classify_latency_regression(20.0, 140.0, entity_key="API-0012")
    assert finding is not None
    assert finding.category == RootCauseCategory.LATENCY_P95_REGRESSION
    assert finding.severity == Severity.HIGH
