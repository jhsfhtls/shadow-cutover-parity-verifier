# shadow-cutover-parity-verifier

Open-Core **Strangler Fig & Zero-Downtime Cutover Verifier** (`POP_T_020`, `POP_B_180`, `POP_T_017`, `POP_T_092`, `POP_T_036`, `POP_T_048`, `POP_T_154`). Proves mathematical `DECIMAL(18,4)` and REST contract parity before switching production traffic—with `SideEffectGuard` anti-mutation barriers, DuckDB hash-bucket diffing (`100k+` rows `< 5s`), 6-category FDE root-cause classification, and a `SHA-256` hash-chained canary state machine (`< 50ms` auto-rollback).

## Quickstart (Isolated `.venv`)
```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\python.exe scripts\generate_cutover_workload.py --seed 42 --rows 100000
.\.venv\Scripts\python.exe -m pytest --cov=scp_verifier
```

## 4-Interface Parity (`SDK == CLI == REST == MCP`)

### 1. Python SDK (`ShadowCutoverVerifier`)
```python
from scp_verifier import ShadowCutoverVerifier

svc = ShadowCutoverVerifier()
diff = svc.diff_sql("~/.scp-verifier/workloads/seed_42/legacy.duckdb", "~/.scp-verifier/workloads/seed_42/candidate_clean.duckdb")
```

### 2. CLI (`scp`)
```bash
scp diff-sql ~/.scp-verifier/workloads/seed_42/legacy.duckdb ~/.scp-verifier/workloads/seed_42/candidate_clean.duckdb
scp replay-api ~/.scp-verifier/workloads/seed_42/api_workload.jsonl --variant clean
scp diagnose ~/.scp-verifier/workloads/seed_42/legacy.duckdb ~/.scp-verifier/workloads/seed_42/candidate_buggy.duckdb
scp cutover init mig-001 && scp cutover advance mig-001
scp certify mig-001 --rows 100000 --api-requests 100
scp eval
```

### 3. FastAPI REST (`/api/v1/*`, default `127.0.0.1:8090`)
```bash
python -c "from scp_verifier.api import serve; serve()"
```

### 4. MCP Server (`scp-mcp`, read-only `stdio` with `<untrusted_data>`)
Exposes `scp_diff_sql`, `scp_diagnose`, `scp_cutover_status`, and `scp_eval` over JSON-RPC 2.0 `stdio`.

## Guardrails
- **100% Stateless:** Zero secrets, `.env`, or production client dumps in Git; runtime artifacts isolate to `~/.scp-verifier/`.
- **Zero Shadow Mutations:** `SQLTarget` enforces `read_only=True`; `HTTPTarget` routes `POST/PUT/PATCH/DELETE` to `MockMutationSink` (`dry_run=True`).
- **Fail-Closed Cutover:** Any critical financial mismatch or `P95` regression triggers `AUTO_ROLLBACK_TO_LEGACY` in `< 50ms`.
