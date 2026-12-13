"""Unit tests for deterministic ParityEvalSuite and C.O.R.E. evals JSON exporter."""

from __future__ import annotations

import json
from pathlib import Path

from scp_verifier.evals import (
    ParityEvalSuite,
    export_core_skill_eval_cases,
    export_eval_report_json,
)
from scp_verifier.shield import ClientPathShield


def test_parity_eval_suite_deterministic_and_exports(tmp_path: Path) -> None:
    shield = ClientPathShield(allowed_roots=(tmp_path,))
    suite = ParityEvalSuite(seed=42, num_rows=1_000, num_api_requests=60, shield=shield)

    rep_a = suite.run(work_dir=tmp_path / "run_a")
    rep_b = suite.run(work_dir=tmp_path / "run_b")

    assert rep_a.cost_usd == "0.00"
    assert rep_a.deterministic is True
    assert rep_a.total_cases == 5
    assert rep_a.passed_cases == 5
    assert rep_a.pass_rate == "1.0000"

    sig_a = [
        (c.case_id, c.actual_outcome, c.passed, c.detected_categories) for c in rep_a.cases
    ]
    sig_b = [
        (c.case_id, c.actual_outcome, c.passed, c.detected_categories) for c in rep_b.cases
    ]
    assert sig_a == sig_b

    report_path = export_eval_report_json(
        rep_a, tmp_path / "out" / "eval_report.json", shield=shield
    )
    cases_path = export_core_skill_eval_cases(
        tmp_path / "out" / "eval_cases.json", shield=shield
    )

    for p in (report_path, cases_path):
        raw = p.read_bytes()
        assert not raw.startswith(b"\xef\xbb\xbf")
        assert b"\r" not in raw

    contract = json.loads(cases_path.read_text(encoding="utf-8"))
    assert contract["skill_name"] == "tech-shadow-cutover-parity"
    assert contract["governing_pop"] == "POP_T_020"
    assert len(contract["eval_cases"]) >= 4
    seen_ids: set[str] = set()
    for case in contract["eval_cases"]:
        assert case["id"] not in seen_ids
        seen_ids.add(case["id"])
        assert case["prompt"].strip()
        assert not (set(case["expected_tool_calls"]) & set(case["forbidden_tool_calls"]))
        assert len(case["expected_output_substrings"]) >= 1
