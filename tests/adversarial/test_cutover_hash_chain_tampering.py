"""Adversarial test detecting SQLite WAL hash-chain tampering."""

from __future__ import annotations

import sqlite3
from decimal import Decimal
from pathlib import Path

import pytest

from scp_verifier.cutover import (
    CanaryCutoverController,
    GateEvaluationInput,
    HashChainIntegrityError,
)
from scp_verifier.shield import ClientPathShield


def test_detects_sqlite_audit_trail_tampering(tmp_path: Path) -> None:
    shield = ClientPathShield(allowed_roots=(tmp_path,))
    db_path = tmp_path / "cutover.db"
    ctrl = CanaryCutoverController(db_path=db_path, shield=shield)
    ctrl.initialize("mig-tamper")
    ctrl.evaluate_and_advance("mig-tamper", GateEvaluationInput(0, 0, Decimal("1.0000")))

    raw_conn = sqlite3.connect(str(db_path))
    try:
        raw_conn.execute(
            "UPDATE cutover_events SET to_stage = 'CUTOVER_100_PCT' "
            "WHERE migration_id = 'mig-tamper' AND seq = 1"
        )
        raw_conn.commit()
    finally:
        raw_conn.close()

    ok, msg = ctrl.verify_chain("mig-tamper")
    assert ok is False
    assert "SHA-256" in msg

    with pytest.raises(HashChainIntegrityError):
        ctrl.evaluate_and_advance("mig-tamper", GateEvaluationInput(0, 0, Decimal("1.0000")))
