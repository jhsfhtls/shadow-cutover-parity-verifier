# shadow-cutover-parity-verifier

Stateless Open-Core engine for **zero-downtime Strangler Fig cutovers**: isolated dual-run shadow replay (SQL + REST), streaming DuckDB hash-bucket diff in exact `DECIMAL(18,4)`, deterministic 6-category root-cause classifier, and a `SHA-256` hash-chained canary cutover state machine with `< 50ms` auto-rollback.

## Core Guardrails
- **100% Stateless & Zero Real Client Data:** Synthetic deterministic workloads (`seed=42`) materialize under `~/.scp-verifier/workloads/` (never committed to Git).
- **Anti-Mutation Safety (`SideEffectGuard`):** Shadow SQL requires `read_only=True` and HTTP mutations require `dry_run=True` routed to `MockMutationSink`; violations raise `ShadowMutationSafetyError`.
- **Zero-Float Financial Parity:** Monetary values use `DECIMAL(18,4)` (`ROUND_HALF_EVEN`) with explicit timezone normalization (`America/Manaus`, `America/Sao_Paulo`, `UTC`).

## Quick Setup (Isolated `.venv`)
```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\python.exe scripts\generate_cutover_workload.py --seed 42 --rows 100000
.\.venv\Scripts\python.exe -m pytest
```

## Phase Status
- **Phase 00:** Foundation, `ClientPathShield`, `SideEffectGuard`, ADRs (`001..005`), declarative catalogs, and deterministic `seed=42` dual workload generator.
