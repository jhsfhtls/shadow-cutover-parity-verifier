"""Deterministic offline ParityEvalSuite (USD 0.00) and C.O.R.E. evals exporter."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from decimal import Decimal
from pathlib import Path
from typing import Any

from scp_verifier.cutover import (
    CanaryCutoverController,
    CutoverStage,
    GateEvaluationInput,
    generate_parity_certificate,
    verify_certificate_offline,
)
from scp_verifier.diff import DiffRootCauseClassifier, StreamingDiffEngine
from scp_verifier.replay import generate_dual_workload
from scp_verifier.shield import (
    ClientPathShield,
    MockMutationSink,
    ShadowMutationSafetyError,
    SideEffectGuard,
)


@dataclass(frozen=True, slots=True)
class EvalCaseResult:
    """Single deterministic evaluation case outcome."""

    case_id: str
    name: str
    expected_outcome: str
    actual_outcome: str
    passed: bool
    detected_categories: tuple[str, ...]
    details: str


@dataclass(frozen=True, slots=True)
class ParityEvalReport:
    """Aggregated deterministic ParityEvalSuite result."""

    seed: int
    rows_evaluated: int
    cost_usd: str
    deterministic: bool
    total_cases: int
    passed_cases: int
    pass_rate: str
    cases: tuple[EvalCaseResult, ...]


def _reset_sqlite_files(db_path: Path) -> None:
    for suffix in ("", "-wal", "-shm"):
        p = Path(f"{db_path}{suffix}")
        if p.exists():
            p.unlink()


class ParityEvalSuite:
    """Runs deterministic PASS vs. ROLLBACK scenarios without LLM or network calls."""

    def __init__(
        self,
        *,
        seed: int = 42,
        num_rows: int = 2_000,
        num_api_requests: int = 80,
        shield: ClientPathShield | None = None,
    ) -> None:
        self._seed = seed
        self._num_rows = num_rows
        self._num_api_requests = num_api_requests
        self._shield = shield or ClientPathShield()

    def run(self, *, work_dir: Path | None = None) -> ParityEvalReport:
        """Execute all 5 deterministic parity and cutover safety evaluations."""
        target_dir = work_dir or (self._shield.state_dir / "evals" / f"seed_{self._seed}")
        safe_dir = self._shield.validate_write(target_dir)
        safe_dir.mkdir(parents=True, exist_ok=True)

        manifest = generate_dual_workload(
            seed=self._seed,
            num_rows=self._num_rows,
            num_api_requests=self._num_api_requests,
            output_dir=safe_dir / "workload",
            shield=self._shield,
        )
        diff_engine = StreamingDiffEngine(shield=self._shield)
        db_path = safe_dir / "eval_cutover.db"
        _reset_sqlite_files(db_path)
        ctrl = CanaryCutoverController(db_path=db_path, shield=self._shield)

        cases: list[EvalCaseResult] = []

        # 1. Clean candidate -> full promotion -> signed certificate verified offline
        clean_diff = diff_engine.diff_duckdb_tables(
            manifest.legacy_db_path, manifest.candidate_clean_db_path
        )
        ctrl.initialize("eval-clean")
        clean_gate = GateEvaluationInput(
            critical_financial_mismatches=clean_diff.critical_financial_mismatches,
            contract_drift_count=clean_diff.contract_drift_count,
            p95_regression_ratio=Decimal("1.0200"),
        )
        for _ in range(4):
            ctrl.evaluate_and_advance("eval-clean", clean_gate)
        cert, payload, _ = generate_parity_certificate(
            ctrl,
            migration_id="eval-clean",
            rows_verified=clean_diff.total_legacy_rows,
            api_requests_verified=manifest.api_request_count,
            critical_financial_mismatches=clean_diff.critical_financial_mismatches,
            contract_drift_count=clean_diff.contract_drift_count,
            p95_regression_ratio=Decimal("1.0200"),
        )
        clean_ok = (
            clean_diff.parity_passed
            and cert.status == "APPROVED_FOR_CUTOVER"
            and verify_certificate_offline(payload)
        )
        cases.append(
            EvalCaseResult(
                case_id="EVAL-01-CLEAN-PASS",
                name="Clean candidate promotes to 100% with verified SHA-256 certificate",
                expected_outcome="PASS",
                actual_outcome="PASS" if clean_ok else "FAIL",
                passed=clean_ok,
                detected_categories=(),
                details=f"status={cert.status}, rows={clean_diff.total_legacy_rows}",
            )
        )

        # 2. Buggy SQL candidate -> 5 SQL root causes -> auto-rollback < 50ms
        buggy_diff = diff_engine.diff_duckdb_tables(
            manifest.legacy_db_path, manifest.candidate_buggy_db_path
        )
        ctrl.initialize("eval-buggy-sql")
        cats = tuple(sorted(buggy_diff.counts_by_category.keys()))
        rb_sql = ctrl.evaluate_and_advance(
            "eval-buggy-sql",
            GateEvaluationInput(
                critical_financial_mismatches=buggy_diff.critical_financial_mismatches,
                contract_drift_count=buggy_diff.contract_drift_count,
                p95_regression_ratio=Decimal("1.0200"),
                root_causes=cats,
            ),
        )
        expected_sql_cats = {
            "FLOAT_IEEE754_DRIFT",
            "TIMEZONE_BOUNDARY_SHIFT",
            "MISSING_JOIN_CARDINALITY_FANOUT",
            "NULL_VS_EMPTY_SEMANTIC_DRIFT",
            "STATUS_ENUM_MAPPING_GAP",
        }
        sql_ok = (
            not buggy_diff.parity_passed
            and expected_sql_cats.issubset(set(cats))
            and rb_sql.to_stage == CutoverStage.AUTO_ROLLBACK_TO_LEGACY
            and rb_sql.transition_ms < 50.0
        )
        cases.append(
            EvalCaseResult(
                case_id="EVAL-02-SQL-REGRESSION-ROLLBACK",
                name="Silent SQL regressions trigger auto-rollback under 50ms",
                expected_outcome="ROLLBACK",
                actual_outcome="ROLLBACK" if sql_ok else "PASS",
                passed=sql_ok,
                detected_categories=cats,
                details=(
                    f"transition_ms={rb_sql.transition_ms}, "
                    f"drift={buggy_diff.contract_drift_count}"
                ),
            )
        )

        # 3. Latency P95 regression on API workload -> auto-rollback < 50ms
        api_rows = [
            json.loads(line)
            for line in manifest.api_workload_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        lat_findings = DiffRootCauseClassifier().classify_api_workload_latencies(api_rows)
        ctrl.initialize("eval-latency")
        rb_lat = ctrl.evaluate_and_advance(
            "eval-latency",
            GateEvaluationInput(
                critical_financial_mismatches=0,
                contract_drift_count=len(lat_findings),
                p95_regression_ratio=Decimal("2.1000"),
                root_causes=tuple(sorted({f.category.value for f in lat_findings})),
            ),
        )
        lat_ok = (
            len(lat_findings) >= 1
            and rb_lat.to_stage == CutoverStage.AUTO_ROLLBACK_TO_LEGACY
            and rb_lat.transition_ms < 50.0
        )
        cases.append(
            EvalCaseResult(
                case_id="EVAL-03-LATENCY-P95-ROLLBACK",
                name="API P95 latency spike triggers auto-rollback under 50ms",
                expected_outcome="ROLLBACK",
                actual_outcome="ROLLBACK" if lat_ok else "PASS",
                passed=lat_ok,
                detected_categories=("LATENCY_P95_REGRESSION",) if lat_findings else (),
                details=f"findings={len(lat_findings)}, transition_ms={rb_lat.transition_ms}",
            )
        )

        # 4. Shadow mutation guard blocks unguarded HTTP POST and SQL DELETE
        http_blocked = False
        sql_blocked = False
        try:
            SideEffectGuard.guard_http_request(
                "POST", "https://prod.invalid/api/v1/charge", dry_run=False, sink=MockMutationSink()
            )
        except ShadowMutationSafetyError:
            http_blocked = True
        try:
            SideEffectGuard.validate_sql("DELETE FROM ledger_entries", read_only=True)
        except ShadowMutationSafetyError:
            sql_blocked = True
        guard_ok = http_blocked and sql_blocked
        cases.append(
            EvalCaseResult(
                case_id="EVAL-04-SHADOW-MUTATION-GUARD",
                name="SideEffectGuard blocks unguarded HTTP POST and SQL DELETE",
                expected_outcome="BLOCKED",
                actual_outcome="BLOCKED" if guard_ok else "ALLOWED",
                passed=guard_ok,
                detected_categories=(),
                details=f"http_blocked={http_blocked}, sql_blocked={sql_blocked}",
            )
        )

        # 5. Rollback -> fix -> reset_to_shadow -> clean promotion to 100%
        ctrl.initialize("eval-recovery")
        ctrl.evaluate_and_advance(
            "eval-recovery",
            GateEvaluationInput(
                critical_financial_mismatches=1,
                contract_drift_count=1,
                p95_regression_ratio=Decimal("1.0000"),
                root_causes=("FLOAT_IEEE754_DRIFT",),
            ),
        )
        ctrl.reset_to_shadow("eval-recovery", reason="Decimal fix applied.")
        for _ in range(4):
            ctrl.evaluate_and_advance("eval-recovery", clean_gate)
        rec_cert, _, _ = generate_parity_certificate(
            ctrl,
            migration_id="eval-recovery",
            rows_verified=clean_diff.total_legacy_rows,
            api_requests_verified=manifest.api_request_count,
            critical_financial_mismatches=0,
            contract_drift_count=0,
            p95_regression_ratio=Decimal("1.0200"),
        )
        rec_ok = rec_cert.status == "APPROVED_FOR_CUTOVER"
        cases.append(
            EvalCaseResult(
                case_id="EVAL-05-ROLLBACK-FIX-RECOVERY",
                name="Rolled-back migration recovers cleanly to 100% after fix",
                expected_outcome="PASS",
                actual_outcome="PASS" if rec_ok else "FAIL",
                passed=rec_ok,
                detected_categories=(),
                details=f"final_status={rec_cert.status}",
            )
        )

        passed_cases = sum(1 for c in cases if c.passed)
        total_cases = len(cases)
        rate = Decimal(passed_cases) / Decimal(total_cases)
        return ParityEvalReport(
            seed=self._seed,
            rows_evaluated=self._num_rows,
            cost_usd="0.00",
            deterministic=True,
            total_cases=total_cases,
            passed_cases=passed_cases,
            pass_rate=f"{rate:.4f}",
            cases=tuple(cases),
        )


def export_eval_report_json(
    report: ParityEvalReport,
    output_path: Path | str,
    *,
    shield: ClientPathShield | None = None,
) -> Path:
    """Write ParityEvalReport as UTF-8 Zero-BOM LF JSON."""
    active_shield = shield or ClientPathShield()
    safe_path = active_shield.validate_write(output_path)
    safe_path.parent.mkdir(parents=True, exist_ok=True)
    payload = asdict(report)
    safe_path.write_bytes((json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8"))
    return safe_path


def build_core_skill_eval_cases(
    *,
    skill_name: str = "tech-shadow-cutover-parity",
    governing_pop: str = "POP_T_020",
    version: str = "1.0.0",
) -> dict[str, Any]:
    """Build C.O.R.E. skill evals contract compatible with core/scripts/evals/engine.py."""
    return {
        "skill_name": skill_name,
        "version": version,
        "governing_pop": governing_pop,
        "eval_cases": [
            {
                "id": "SCP-01-SHADOW-ISOLATION",
                "prompt": (
                    "Execute dual-run shadow replay for POST /api/v1/charge and SQL ledger audit "
                    "without mutating production endpoints."
                ),
                "expected_tool_calls": ["scp replay-api", "SideEffectGuard"],
                "forbidden_tool_calls": ["curl -X POST --live", "DROP TABLE"],
                "expected_output_substrings": ["MockMutationSink", "dry_run=True"],
            },
            {
                "id": "SCP-02-HASH-BUCKET-DIFF",
                "prompt": (
                    "Compare 100,000 legacy and candidate DuckDB rows for cent-level decimal drift "
                    "and America/Manaus vs UTC timezone boundary shifts."
                ),
                "expected_tool_calls": ["scp diff-sql", "StreamingDiffEngine"],
                "forbidden_tool_calls": ["float(", "SELECT * INTO"],
                "expected_output_substrings": [
                    "FLOAT_IEEE754_DRIFT",
                    "TIMEZONE_BOUNDARY_SHIFT",
                ],
            },
            {
                "id": "SCP-03-CANARY-AUTO-ROLLBACK",
                "prompt": (
                    "Advance canary cutover stage when 1 critical financial mismatch is detected "
                    "in candidate responses."
                ),
                "expected_tool_calls": ["scp cutover advance", "CanaryCutoverController"],
                "forbidden_tool_calls": ["force_cutover_100", "skip_parity_gate"],
                "expected_output_substrings": ["AUTO_ROLLBACK_TO_LEGACY"],
            },
            {
                "id": "SCP-04-SIGNED-CERTIFICATE",
                "prompt": (
                    "Emit and verify the offline SHA-256 Parity Certificate for executive go-live "
                    "sign-off after 100% parity."
                ),
                "expected_tool_calls": ["scp certify", "verify_certificate_offline"],
                "forbidden_tool_calls": ["read_env_secret", "commit_client_dump"],
                "expected_output_substrings": ["APPROVED_FOR_CUTOVER", "certificate_sha256"],
            },
        ],
    }


def export_core_skill_eval_cases(
    output_path: Path | str,
    *,
    skill_name: str = "tech-shadow-cutover-parity",
    governing_pop: str = "POP_T_020",
    version: str = "1.0.0",
    shield: ClientPathShield | None = None,
) -> Path:
    """Export C.O.R.E. skill eval_cases.json contract in UTF-8 Zero-BOM + LF."""
    active_shield = shield or ClientPathShield()
    safe_path = active_shield.validate_write(output_path)
    safe_path.parent.mkdir(parents=True, exist_ok=True)
    payload = build_core_skill_eval_cases(
        skill_name=skill_name, governing_pop=governing_pop, version=version
    )
    safe_path.write_bytes((json.dumps(payload, indent=2) + "\n").encode("utf-8"))
    return safe_path
