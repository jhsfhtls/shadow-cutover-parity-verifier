"""Canonical SDK facade for shadow-cutover-parity-verifier."""

from __future__ import annotations

import json
from dataclasses import asdict
from decimal import Decimal
from pathlib import Path
from typing import Any

import httpx

from scp_verifier.cutover import (
    CanaryCutoverController,
    CutoverEvent,
    CutoverGatePolicy,
    GateEvaluationInput,
    generate_parity_certificate,
    write_certificate_bundle,
)
from scp_verifier.diff import DiffRootCauseClassifier, StreamingDiffEngine
from scp_verifier.evals import ParityEvalSuite
from scp_verifier.replay import HTTPTarget, ParityPolicy, ShadowReplayEngine
from scp_verifier.shield import ClientPathShield, MockMutationSink


def _event_to_dict(ev: CutoverEvent) -> dict[str, Any]:
    return {
        "seq": ev.seq,
        "migration_id": ev.migration_id,
        "from_stage": ev.from_stage.value,
        "to_stage": ev.to_stage.value,
        "traffic_pct": ev.traffic_pct,
        "action": ev.action,
        "reason": ev.reason,
        "root_causes": list(ev.root_causes),
        "transition_ms": ev.transition_ms,
        "created_at_utc": ev.created_at_utc,
        "prev_hash": ev.prev_hash,
        "event_hash": ev.event_hash,
    }


class ShadowCutoverVerifier:
    """Single canonical facade powering SDK, CLI (`scp`), FastAPI, and MCP (`scp-mcp`)."""

    def __init__(
        self,
        *,
        state_dir: Path | None = None,
        db_path: Path | None = None,
        shield: ClientPathShield | None = None,
        policy: ParityPolicy | None = None,
        gate_policy: CutoverGatePolicy | None = None,
    ) -> None:
        self._shield = shield or ClientPathShield(state_dir=state_dir)
        self._policy = policy or ParityPolicy()
        self._gate_policy = gate_policy or CutoverGatePolicy()
        self._classifier = DiffRootCauseClassifier(policy=self._policy)
        self._diff_engine = StreamingDiffEngine(
            policy=self._policy, classifier=self._classifier, shield=self._shield
        )
        self._controller = CanaryCutoverController(
            db_path=db_path, policy=self._gate_policy, shield=self._shield
        )

    @property
    def shield(self) -> ClientPathShield:
        return self._shield

    def diff_sql(
        self,
        legacy_db: Path | str,
        candidate_db: Path | str,
        *,
        table_name: str = "ledger_entries",
        key_column: str = "entry_id",
        num_buckets: int | None = None,
    ) -> dict[str, Any]:
        """Run streaming DuckDB hash-bucket diff and classify discrepancies."""
        report = self._diff_engine.diff_duckdb_tables(
            legacy_db,
            candidate_db,
            table_name=table_name,
            key_column=key_column,
            num_buckets=num_buckets,
        )
        return {
            "total_legacy_rows": report.total_legacy_rows,
            "total_candidate_rows": report.total_candidate_rows,
            "num_buckets": report.num_buckets,
            "divergent_buckets": list(report.divergent_buckets),
            "counts_by_category": report.counts_by_category,
            "critical_financial_mismatches": report.critical_financial_mismatches,
            "contract_drift_count": report.contract_drift_count,
            "parity_passed": report.parity_passed,
            "elapsed_ms": report.elapsed_ms,
            "discrepancies": [
                {
                    "entity_key": d.entity_key,
                    "field_name": d.field_name,
                    "legacy_value": d.legacy_value,
                    "candidate_value": d.candidate_value,
                    "category": d.category.value,
                    "severity": d.severity.value,
                    "diagnosis_pt_br": d.diagnosis_pt_br,
                    "bucket_id": d.bucket_id,
                }
                for d in report.discrepancies
            ],
        }

    def replay_api(
        self,
        workload_jsonl: Path | str,
        *,
        candidate_variant: str = "clean",
    ) -> dict[str, Any]:
        """Replay recorded REST traffic offline with strict dry-run mutation isolation."""
        if candidate_variant not in {"clean", "buggy"}:
            raise ValueError("candidate_variant must be 'clean' or 'buggy'")
        safe_path = self._shield.validate_read(workload_jsonl)
        records: list[dict[str, Any]] = [
            json.loads(line)
            for line in safe_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        cand_key = (
            "candidate_clean_response"
            if candidate_variant == "clean"
            else "candidate_buggy_response"
        )
        by_path = {str(r["path"]): r for r in records}

        def make_transport(resp_key: str) -> httpx.MockTransport:
            def handler(request: httpx.Request) -> httpx.Response:
                rec = by_path[request.url.path]
                payload = dict(rec[resp_key])
                return httpx.Response(
                    int(payload.get("status_code", 200)),
                    content=json.dumps(payload).encode("utf-8"),
                )

            return httpx.MockTransport(handler)

        leg_sink = MockMutationSink()
        cand_sink = MockMutationSink()
        with (
            HTTPTarget(
                "https://legacy.local",
                name="legacy_api",
                dry_run=True,
                sink=leg_sink,
                transport=make_transport("legacy_response"),
            ) as leg_target,
            HTTPTarget(
                "https://candidate.local",
                name=f"candidate_{candidate_variant}",
                dry_run=True,
                sink=cand_sink,
                transport=make_transport(cand_key),
            ) as cand_target,
        ):
            summary = ShadowReplayEngine().replay_api_batch(leg_target, cand_target, records)

        return {
            "candidate_variant": candidate_variant,
            "total_requests": summary.total_requests,
            "matched_count": summary.matched_count,
            "mismatched_count": summary.mismatched_count,
            "intercepted_mutations_count": summary.intercepted_mutations_count,
            "legacy_p95_ms": summary.legacy_p95_ms,
            "candidate_p95_ms": summary.candidate_p95_ms,
            "p95_regression_ratio": f"{summary.p95_regression_ratio:.4f}",
        }

    def diagnose(
        self,
        legacy_db: Path | str,
        candidate_db: Path | str,
        *,
        api_workload_jsonl: Path | str | None = None,
        candidate_variant: str = "buggy",
    ) -> dict[str, Any]:
        """Run unified SQL + optional REST latency diagnosis."""
        sql_res = self.diff_sql(legacy_db, candidate_db)
        lat_findings: list[dict[str, Any]] = []
        if api_workload_jsonl is not None:
            safe_api = self._shield.validate_read(api_workload_jsonl)
            rows = [
                json.loads(line)
                for line in safe_api.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            cand_key = (
                "candidate_clean_response"
                if candidate_variant == "clean"
                else "candidate_buggy_response"
            )
            for f in self._classifier.classify_api_workload_latencies(rows, candidate_key=cand_key):
                lat_findings.append(
                    {
                        "entity_key": f.entity_key,
                        "field_name": f.field_name,
                        "legacy_value": f.legacy_value,
                        "candidate_value": f.candidate_value,
                        "category": f.category.value,
                        "severity": f.severity.value,
                        "diagnosis_pt_br": f.diagnosis_pt_br,
                    }
                )
        counts = dict(sql_res["counts_by_category"])
        if lat_findings:
            counts["LATENCY_P95_REGRESSION"] = len(lat_findings)
        return {
            "parity_passed": bool(sql_res["parity_passed"]) and not lat_findings,
            "critical_financial_mismatches": sql_res["critical_financial_mismatches"],
            "contract_drift_count": int(sql_res["contract_drift_count"]) + len(lat_findings),
            "counts_by_category": dict(sorted(counts.items())),
            "sql_discrepancies": sql_res["discrepancies"],
            "latency_findings": lat_findings,
        }

    def cutover_init(self, migration_id: str) -> dict[str, Any]:
        return _event_to_dict(self._controller.initialize(migration_id))

    def cutover_status(self, migration_id: str) -> dict[str, Any]:
        ev = self._controller.get_status(migration_id)
        ok, msg = self._controller.verify_chain(migration_id)
        data = _event_to_dict(ev)
        data["chain_verified"] = ok
        data["chain_message"] = msg
        return data

    def cutover_advance(
        self,
        migration_id: str,
        *,
        critical_financial_mismatches: int,
        contract_drift_count: int,
        p95_regression_ratio: str | Decimal,
        root_causes: tuple[str, ...] = (),
    ) -> dict[str, Any]:
        ev = self._controller.evaluate_and_advance(
            migration_id,
            GateEvaluationInput(
                critical_financial_mismatches=critical_financial_mismatches,
                contract_drift_count=contract_drift_count,
                p95_regression_ratio=Decimal(str(p95_regression_ratio)),
                root_causes=tuple(root_causes),
            ),
        )
        return _event_to_dict(ev)

    def cutover_rollback(
        self,
        migration_id: str,
        *,
        reason: str,
        root_causes: tuple[str, ...] = (),
    ) -> dict[str, Any]:
        ev = self._controller.rollback(migration_id, reason=reason, root_causes=root_causes)
        return _event_to_dict(ev)

    def cutover_reset(self, migration_id: str, *, reason: str) -> dict[str, Any]:
        return _event_to_dict(self._controller.reset_to_shadow(migration_id, reason=reason))

    def certify(
        self,
        migration_id: str,
        *,
        rows_verified: int,
        api_requests_verified: int,
        critical_financial_mismatches: int,
        contract_drift_count: int,
        p95_regression_ratio: str | Decimal,
        root_causes: tuple[str, ...] = (),
        output_dir: Path | str | None = None,
    ) -> dict[str, Any]:
        """Generate SHA-256 Parity Certificate and optionally persist JSON + PT-BR MD."""
        cert, payload, md_text = generate_parity_certificate(
            self._controller,
            migration_id=migration_id,
            rows_verified=rows_verified,
            api_requests_verified=api_requests_verified,
            critical_financial_mismatches=critical_financial_mismatches,
            contract_drift_count=contract_drift_count,
            p95_regression_ratio=Decimal(str(p95_regression_ratio)),
            root_causes=root_causes,
        )
        result: dict[str, Any] = {
            "certificate": payload,
            "markdown_pt_br": md_text,
            "certificate_sha256": cert.certificate_sha256,
        }
        if output_dir is not None:
            j_path, m_path = write_certificate_bundle(
                output_dir, cert, payload, md_text, shield=self._shield
            )
            result["json_path"] = j_path.as_posix()
            result["markdown_path"] = m_path.as_posix()
        return result

    def run_evals(
        self,
        *,
        seed: int = 42,
        num_rows: int = 1_000,
        work_dir: Path | str | None = None,
    ) -> dict[str, Any]:
        """Run deterministic offline ParityEvalSuite (USD 0.00)."""
        suite = ParityEvalSuite(seed=seed, num_rows=num_rows, shield=self._shield)
        report = suite.run(work_dir=Path(work_dir) if work_dir is not None else None)
        normalized: dict[str, Any] = json.loads(json.dumps(asdict(report)))
        return normalized
