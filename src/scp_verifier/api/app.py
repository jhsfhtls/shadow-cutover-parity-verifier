"""FastAPI `/api/v1/*` adapter delegating strictly to ShadowCutoverVerifier."""

from __future__ import annotations

from typing import Any

import uvicorn
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, ConfigDict, StrictInt, StrictStr

from scp_verifier.cutover import CutoverStateError, HashChainIntegrityError
from scp_verifier.sdk import ShadowCutoverVerifier
from scp_verifier.shield import PathShieldError, ShadowMutationSafetyError


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class DiffSQLRequest(_StrictModel):
    legacy_db: StrictStr
    candidate_db: StrictStr
    table_name: StrictStr = "ledger_entries"
    key_column: StrictStr = "entry_id"
    num_buckets: StrictInt | None = None


class ReplayAPIRequest(_StrictModel):
    workload_jsonl: StrictStr
    candidate_variant: StrictStr = "clean"


class DiagnoseRequest(_StrictModel):
    legacy_db: StrictStr
    candidate_db: StrictStr
    api_workload_jsonl: StrictStr | None = None
    candidate_variant: StrictStr = "buggy"


class CutoverInitRequest(_StrictModel):
    migration_id: StrictStr


class CutoverAdvanceRequest(_StrictModel):
    migration_id: StrictStr
    critical_financial_mismatches: StrictInt = 0
    contract_drift_count: StrictInt = 0
    p95_regression_ratio: StrictStr = "1.0000"
    root_causes: list[StrictStr] = []


class CutoverRollbackRequest(_StrictModel):
    migration_id: StrictStr
    reason: StrictStr
    root_causes: list[StrictStr] = []


class CutoverResetRequest(_StrictModel):
    migration_id: StrictStr
    reason: StrictStr


class CertifyRequest(_StrictModel):
    migration_id: StrictStr
    rows_verified: StrictInt
    api_requests_verified: StrictInt
    critical_financial_mismatches: StrictInt = 0
    contract_drift_count: StrictInt = 0
    p95_regression_ratio: StrictStr = "1.0000"
    root_causes: list[StrictStr] = []
    output_dir: StrictStr | None = None


class EvalRequest(_StrictModel):
    seed: StrictInt = 42
    num_rows: StrictInt = 1_000
    work_dir: StrictStr | None = None


def _run_guarded(fn: Any) -> dict[str, Any]:
    try:
        res: dict[str, Any] = fn()
        return res
    except PathShieldError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except (
        CutoverStateError,
        HashChainIntegrityError,
        ShadowMutationSafetyError,
        ValueError,
        TypeError,
    ) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


def create_app(verifier: ShadowCutoverVerifier | None = None) -> FastAPI:
    """Create FastAPI instance wired to a ShadowCutoverVerifier facade."""
    svc = verifier or ShadowCutoverVerifier()
    api = FastAPI(title="Shadow Cutover Parity Verifier", version="0.1.0")

    @api.get("/api/v1/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "version": "0.1.0"}

    @api.post("/api/v1/diff-sql")
    def diff_sql(req: DiffSQLRequest) -> dict[str, Any]:
        return _run_guarded(
            lambda: svc.diff_sql(
                req.legacy_db,
                req.candidate_db,
                table_name=req.table_name,
                key_column=req.key_column,
                num_buckets=req.num_buckets,
            )
        )

    @api.post("/api/v1/replay-api")
    def replay_api(req: ReplayAPIRequest) -> dict[str, Any]:
        return _run_guarded(
            lambda: svc.replay_api(req.workload_jsonl, candidate_variant=req.candidate_variant)
        )

    @api.post("/api/v1/diagnose")
    def diagnose(req: DiagnoseRequest) -> dict[str, Any]:
        return _run_guarded(
            lambda: svc.diagnose(
                req.legacy_db,
                req.candidate_db,
                api_workload_jsonl=req.api_workload_jsonl,
                candidate_variant=req.candidate_variant,
            )
        )

    @api.post("/api/v1/cutover/init")
    def cutover_init(req: CutoverInitRequest) -> dict[str, Any]:
        return _run_guarded(lambda: svc.cutover_init(req.migration_id))

    @api.get("/api/v1/cutover/{migration_id}/status")
    def cutover_status(migration_id: str) -> dict[str, Any]:
        return _run_guarded(lambda: svc.cutover_status(migration_id))

    @api.post("/api/v1/cutover/advance")
    def cutover_advance(req: CutoverAdvanceRequest) -> dict[str, Any]:
        return _run_guarded(
            lambda: svc.cutover_advance(
                req.migration_id,
                critical_financial_mismatches=req.critical_financial_mismatches,
                contract_drift_count=req.contract_drift_count,
                p95_regression_ratio=req.p95_regression_ratio,
                root_causes=tuple(req.root_causes),
            )
        )

    @api.post("/api/v1/cutover/rollback")
    def cutover_rollback(req: CutoverRollbackRequest) -> dict[str, Any]:
        return _run_guarded(
            lambda: svc.cutover_rollback(
                req.migration_id, reason=req.reason, root_causes=tuple(req.root_causes)
            )
        )

    @api.post("/api/v1/cutover/reset")
    def cutover_reset(req: CutoverResetRequest) -> dict[str, Any]:
        return _run_guarded(lambda: svc.cutover_reset(req.migration_id, reason=req.reason))

    @api.post("/api/v1/certify")
    def certify(req: CertifyRequest) -> dict[str, Any]:
        return _run_guarded(
            lambda: svc.certify(
                req.migration_id,
                rows_verified=req.rows_verified,
                api_requests_verified=req.api_requests_verified,
                critical_financial_mismatches=req.critical_financial_mismatches,
                contract_drift_count=req.contract_drift_count,
                p95_regression_ratio=req.p95_regression_ratio,
                root_causes=tuple(req.root_causes),
                output_dir=req.output_dir,
            )
        )

    @api.post("/api/v1/eval")
    def run_eval(req: EvalRequest) -> dict[str, Any]:
        return _run_guarded(
            lambda: svc.run_evals(seed=req.seed, num_rows=req.num_rows, work_dir=req.work_dir)
        )

    return api


def serve(host: str = "127.0.0.1", port: int = 8090) -> None:
    """Run FastAPI server bound to localhost by default."""
    uvicorn.run(create_app(), host=host, port=port)
