"""Unit tests for CanaryCutoverController state machine and sub-50ms rollback."""

from __future__ import annotations

from decimal import Decimal
from pathlib import Path

import pytest

from scp_verifier.cutover import (
    CanaryCutoverController,
    CutoverGatePolicy,
    CutoverStage,
    CutoverStateError,
    GateEvaluationInput,
)
from scp_verifier.shield import ClientPathShield


def test_full_canary_promotion_and_gate_yaml(tmp_path: Path) -> None:
    gates_yaml = Path(__file__).resolve().parents[2] / "catalog" / "cutover_gates.yaml"
    policy = CutoverGatePolicy.from_yaml(gates_yaml)
    shield = ClientPathShield(allowed_roots=(tmp_path,))
    ctrl = CanaryCutoverController(
        db_path=tmp_path / "cutover.db", policy=policy, shield=shield
    )

    init_ev = ctrl.initialize("mig-001")
    assert init_ev.to_stage == CutoverStage.SHADOW_0_PCT
    assert init_ev.traffic_pct == 0

    clean = GateEvaluationInput(
        critical_financial_mismatches=0,
        contract_drift_count=0,
        p95_regression_ratio=Decimal("1.0500"),
    )
    expected = (
        CutoverStage.CANARY_5_PCT,
        CutoverStage.CANARY_25_PCT,
        CutoverStage.CANARY_50_PCT,
        CutoverStage.CUTOVER_100_PCT,
    )
    for stage in expected:
        ev = ctrl.evaluate_and_advance("mig-001", clean)
        assert ev.to_stage == stage

    hold = ctrl.evaluate_and_advance("mig-001", clean)
    assert hold.to_stage == CutoverStage.CUTOVER_100_PCT
    assert hold.action == "HOLD_100_PCT"
    assert ctrl.verify_chain("mig-001")[0] is True


def test_auto_rollback_under_50ms_on_financial_or_p95_breach(tmp_path: Path) -> None:
    shield = ClientPathShield(allowed_roots=(tmp_path,))
    ctrl = CanaryCutoverController(db_path=tmp_path / "cutover.db", shield=shield)
    ctrl.initialize("mig-rb")

    clean = GateEvaluationInput(0, 0, Decimal("1.0000"))
    ctrl.evaluate_and_advance("mig-rb", clean)  # -> 5%

    rb_ev = ctrl.evaluate_and_advance(
        "mig-rb",
        GateEvaluationInput(
            critical_financial_mismatches=1,
            contract_drift_count=1,
            p95_regression_ratio=Decimal("1.0000"),
            root_causes=("FLOAT_IEEE754_DRIFT",),
        ),
    )
    assert rb_ev.to_stage == CutoverStage.AUTO_ROLLBACK_TO_LEGACY
    assert rb_ev.traffic_pct == 0
    assert rb_ev.transition_ms < 50.0
    assert "FLOAT_IEEE754_DRIFT" in rb_ev.root_causes

    with pytest.raises(CutoverStateError):
        ctrl.evaluate_and_advance("mig-rb", clean)

    ctrl.reset_to_shadow("mig-rb", reason="Corrigido arredondamento Decimal.")
    promoted = ctrl.evaluate_and_advance("mig-rb", clean)
    assert promoted.to_stage == CutoverStage.CANARY_5_PCT

    # P95 regression breach also triggers auto-rollback
    rb_p95 = ctrl.evaluate_and_advance(
        "mig-rb",
        GateEvaluationInput(0, 0, Decimal("1.5000"), root_causes=("LATENCY_P95_REGRESSION",)),
    )
    assert rb_p95.to_stage == CutoverStage.AUTO_ROLLBACK_TO_LEGACY
    assert rb_p95.transition_ms < 50.0
