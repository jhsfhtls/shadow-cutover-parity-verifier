"""Unit tests for SHA-256 ParityCertificate generation and offline verification."""

from __future__ import annotations

from decimal import Decimal
from pathlib import Path

from scp_verifier.cutover import (
    CanaryCutoverController,
    GateEvaluationInput,
    generate_parity_certificate,
    verify_certificate_offline,
    write_certificate_bundle,
)
from scp_verifier.shield import ClientPathShield


def test_parity_certificate_approved_blocked_and_tamper_detection(tmp_path: Path) -> None:
    shield = ClientPathShield(allowed_roots=(tmp_path,))
    ctrl = CanaryCutoverController(db_path=tmp_path / "cutover.db", shield=shield)
    ctrl.initialize("mig-cert")
    clean = GateEvaluationInput(0, 0, Decimal("1.0200"))
    for _ in range(4):
        ctrl.evaluate_and_advance("mig-cert", clean)

    cert, payload, md_text = generate_parity_certificate(
        ctrl,
        migration_id="mig-cert",
        rows_verified=100_000,
        api_requests_verified=100,
        critical_financial_mismatches=0,
        contract_drift_count=0,
        p95_regression_ratio=Decimal("1.0200"),
    )
    assert cert.status == "APPROVED_FOR_CUTOVER"
    assert verify_certificate_offline(payload) is True

    tampered = dict(payload)
    tampered["rows_verified"] = 999_999
    assert verify_certificate_offline(tampered) is False

    json_path, md_path = write_certificate_bundle(
        tmp_path / "certs", cert, payload, md_text, shield=shield
    )
    assert json_path.is_file()
    assert md_path.is_file()
    assert "APROVADO PARA CUTOVER" in md_path.read_text(encoding="utf-8")
    assert b"\r" not in md_path.read_bytes()

    ctrl.rollback("mig-cert", reason="Teste de bloqueio", root_causes=("LATENCY_P95_REGRESSION",))
    blocked, blocked_payload, blocked_md = generate_parity_certificate(
        ctrl,
        migration_id="mig-cert",
        rows_verified=100_000,
        api_requests_verified=100,
        critical_financial_mismatches=0,
        contract_drift_count=1,
        p95_regression_ratio=Decimal("1.6000"),
        root_causes=("LATENCY_P95_REGRESSION",),
    )
    assert blocked.status == "BLOCKED_ROLLBACK_REQUIRED"
    assert verify_certificate_offline(blocked_payload) is True
    assert "BLOQUEADO / ROLLBACK OBRIGATÓRIO" in blocked_md
