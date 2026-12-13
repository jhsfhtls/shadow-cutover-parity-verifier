"""Typer CLI (`scp`) delegating strictly to ShadowCutoverVerifier."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated, Any

import typer

from scp_verifier.sdk import ShadowCutoverVerifier
from scp_verifier.shield import ClientPathShield

app = typer.Typer(help="Shadow Cutover Parity Verifier CLI (scp).")
cutover_app = typer.Typer(help="Canary cutover state machine commands.")
app.add_typer(cutover_app, name="cutover")


def _build_verifier(
    db_path: Path | None = None,
    allowed_roots: list[Path] | None = None,
) -> ShadowCutoverVerifier:
    shield = ClientPathShield(allowed_roots=allowed_roots or [])
    return ShadowCutoverVerifier(db_path=db_path, shield=shield)


def _emit(payload: dict[str, Any]) -> None:
    typer.echo(json.dumps(payload, indent=2, sort_keys=True))


@app.command("diff-sql")
def diff_sql_cmd(
    legacy_db: Path,
    candidate_db: Path,
    table: str = "ledger_entries",
    key: str = "entry_id",
    buckets: int | None = None,
    allowed_root: Annotated[list[Path] | None, typer.Option("--allowed-root")] = None,
) -> None:
    """Compare legacy and candidate DuckDB tables via hash-buckets."""
    v = _build_verifier(allowed_roots=allowed_root)
    res = v.diff_sql(legacy_db, candidate_db, table_name=table, key_column=key, num_buckets=buckets)
    _emit(res)


@app.command("replay-api")
def replay_api_cmd(
    workload_jsonl: Path,
    variant: str = "clean",
    allowed_root: Annotated[list[Path] | None, typer.Option("--allowed-root")] = None,
) -> None:
    """Replay recorded REST workload offline with dry-run mutation isolation."""
    v = _build_verifier(allowed_roots=allowed_root)
    _emit(v.replay_api(workload_jsonl, candidate_variant=variant))


@app.command("diagnose")
def diagnose_cmd(
    legacy_db: Path,
    candidate_db: Path,
    api_workload: Path | None = None,
    variant: str = "buggy",
    allowed_root: Annotated[list[Path] | None, typer.Option("--allowed-root")] = None,
) -> None:
    """Run SQL + optional REST latency root-cause diagnosis."""
    v = _build_verifier(allowed_roots=allowed_root)
    _emit(
        v.diagnose(
            legacy_db, candidate_db, api_workload_jsonl=api_workload, candidate_variant=variant
        )
    )


@cutover_app.command("init")
def cutover_init_cmd(
    migration_id: str,
    db_path: Path | None = None,
    allowed_root: Annotated[list[Path] | None, typer.Option("--allowed-root")] = None,
) -> None:
    """Initialize a migration at SHADOW_0_PCT."""
    _emit(_build_verifier(db_path, allowed_root).cutover_init(migration_id))


@cutover_app.command("status")
def cutover_status_cmd(
    migration_id: str,
    db_path: Path | None = None,
    allowed_root: Annotated[list[Path] | None, typer.Option("--allowed-root")] = None,
) -> None:
    """Show current canary stage and hash-chain integrity."""
    _emit(_build_verifier(db_path, allowed_root).cutover_status(migration_id))


@cutover_app.command("advance")
def cutover_advance_cmd(
    migration_id: str,
    financial_mismatches: int = 0,
    drift_count: int = 0,
    p95_ratio: str = "1.0000",
    root_cause: Annotated[list[str] | None, typer.Option("--root-cause")] = None,
    db_path: Path | None = None,
    allowed_root: Annotated[list[Path] | None, typer.Option("--allowed-root")] = None,
) -> None:
    """Evaluate gates and promote or trigger sub-50ms auto-rollback."""
    v = _build_verifier(db_path, allowed_root)
    _emit(
        v.cutover_advance(
            migration_id,
            critical_financial_mismatches=financial_mismatches,
            contract_drift_count=drift_count,
            p95_regression_ratio=p95_ratio,
            root_causes=tuple(root_cause or ()),
        )
    )


@cutover_app.command("rollback")
def cutover_rollback_cmd(
    migration_id: str,
    reason: str = "Manual rollback requested via CLI",
    root_cause: Annotated[list[str] | None, typer.Option("--root-cause")] = None,
    db_path: Path | None = None,
    allowed_root: Annotated[list[Path] | None, typer.Option("--allowed-root")] = None,
) -> None:
    """Manually roll back a migration to legacy."""
    v = _build_verifier(db_path, allowed_root)
    _emit(v.cutover_rollback(migration_id, reason=reason, root_causes=tuple(root_cause or ())))


@cutover_app.command("reset")
def cutover_reset_cmd(
    migration_id: str,
    reason: str = "Reset to shadow after remediation",
    db_path: Path | None = None,
    allowed_root: Annotated[list[Path] | None, typer.Option("--allowed-root")] = None,
) -> None:
    """Reset a rolled-back migration back to SHADOW_0_PCT."""
    _emit(_build_verifier(db_path, allowed_root).cutover_reset(migration_id, reason=reason))


@app.command("certify")
def certify_cmd(
    migration_id: str,
    rows: int = 100_000,
    api_requests: int = 100,
    financial_mismatches: int = 0,
    drift_count: int = 0,
    p95_ratio: str = "1.0000",
    output_dir: Path | None = None,
    db_path: Path | None = None,
    allowed_root: Annotated[list[Path] | None, typer.Option("--allowed-root")] = None,
) -> None:
    """Generate SHA-256 Parity Certificate (JSON + PT-BR Markdown)."""
    v = _build_verifier(db_path, allowed_root)
    _emit(
        v.certify(
            migration_id,
            rows_verified=rows,
            api_requests_verified=api_requests,
            critical_financial_mismatches=financial_mismatches,
            contract_drift_count=drift_count,
            p95_regression_ratio=p95_ratio,
            output_dir=output_dir,
        )
    )


@app.command("eval")
def eval_cmd(
    seed: int = 42,
    rows: int = 1_000,
    work_dir: Path | None = None,
    allowed_root: Annotated[list[Path] | None, typer.Option("--allowed-root")] = None,
) -> None:
    """Run deterministic offline ParityEvalSuite (USD 0.00)."""
    res = _build_verifier(allowed_roots=allowed_root).run_evals(
        seed=seed, num_rows=rows, work_dir=work_dir
    )
    _emit(res)
